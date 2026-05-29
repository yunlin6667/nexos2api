import express from 'express';
import axios from 'axios';
import FormData from 'form-data';
import dotenv from 'dotenv';
import config from './config.js';
import fs from 'fs';
import path from 'path';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import crypto from 'crypto';

// 加载环境变量
dotenv.config();

const app = express();

// Security headers
app.use(helmet());

// CORS configuration
const corsOptions = {
  origin: config.corsOrigins
    ? config.corsOrigins.split(',').map(o => o.trim())
    : false,
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Nexos-Chat-Id'],
};
app.use(cors(corsOptions));

// Rate limiting
const limiter = rateLimit({
  windowMs: 1 * 60 * 1000, // 1 minute
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: { message: 'Too many requests, please try again later.', type: 'rate_limit_error' } },
});
app.use(limiter);

app.use(express.json({ limit: '1mb' }));

// Disable x-powered-by (belt-and-suspenders; helmet also does this)
app.disable('x-powered-by');

// UUID v4 format validator
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function isValidUUID(value) {
  return typeof value === 'string' && UUID_RE.test(value);
}

// Authentication middleware
function authenticate(req, res, next) {
  if (!config.apiKey) return next(); // no key configured — skip
  const authHeader = req.headers['authorization'];
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: { message: 'Missing or invalid Authorization header', type: 'auth_error' } });
  }
  const token = authHeader.slice(7);
  if (token !== config.apiKey) {
    return res.status(403).json({ error: { message: 'Invalid API key', type: 'auth_error' } });
  }
  next();
}
app.use(authenticate);

// 当前 Chat ID 文件路径
const CURRENT_CHAT_FILE = './current-chat.json';

// 读取当前 Chat ID
function getCurrentChatId() {
  try {
    if (fs.existsSync(CURRENT_CHAT_FILE)) {
      const data = JSON.parse(fs.readFileSync(CURRENT_CHAT_FILE, 'utf8'));
      if (data.chatId) {
        return data.chatId;
      }
    }
  } catch (error) {
    console.warn('Failed to read current chat ID:', error.message);
  }
  // 如果文件不存在或读取失败，使用 .env 配置
  return config.nexos.chatId;
}

// 保存当前 Chat ID
function setCurrentChatId(chatId) {
  try {
    fs.writeFileSync(CURRENT_CHAT_FILE, JSON.stringify({ chatId }, null, 2));
    console.log(`✓ Current chat ID updated to: ${chatId}`);
    return true;
  } catch (error) {
    console.error('Failed to save current chat ID:', error.message);
    return false;
  }
}

// v1/models 接口
app.get('/v1/models', (req, res) => {
  res.json({
    object: 'list',
    data: config.models
  });
});

// 图片代理接口
app.get('/v1/files/:chatId/:fileId/download', async (req, res) => {
  try {
    const { chatId, fileId } = req.params;

    // Validate UUID format to prevent path traversal / SSRF
    if (!isValidUUID(chatId) || !isValidUUID(fileId)) {
      return res.status(400).json({ error: { message: 'Invalid chatId or fileId format', type: 'validation_error' } });
    }
    
    // 获取 cookies
    let cookies = process.env.NEXOS_COOKIES || config.nexos.cookies;
    if (!cookies) {
      return res.status(500).json({ 
        error: { message: 'Server credentials not configured', type: 'config_error' }
      });
    }
    cookies = cookies.replace(/[\r\n]/g, '').trim();
    
    // 构建 nexos.ai 文件下载 URL
    const fileUrl = `${config.nexos.baseUrl}/api/chat/${chatId}/files/${fileId}/download`;
    
    // 请求文件
    const response = await axios.get(fileUrl, {
      headers: {
        'accept': '*/*',
        'accept-language': 'zh-CN,zh;q=0.9,en;q=0.8',
        'cache-control': 'no-cache',
        'referer': `${config.nexos.baseUrl}/chat/${chatId}`,
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36',
        'cookie': cookies
      },
      responseType: 'stream'
    });
    
    // 转发响应头（只允许安全的头）
    const safeHeaders = ['content-type', 'content-length', 'content-disposition'];
    for (const h of safeHeaders) {
      if (response.headers[h]) {
        res.setHeader(h, response.headers[h]);
      }
    }
    
    // 流式传输文件
    response.data.pipe(res);
  } catch (error) {
    console.error('File download error:', error.message);
    const status = error.response?.status || 500;
    res.status(status).json({
      error: {
        message: status === 500 ? 'Internal server error' : 'File download failed',
        type: 'file_download_error'
      }
    });
  }
});

// v1/chat/completions 接口
app.post('/v1/chat/completions', async (req, res) => {
  try {
    const { messages, model, temperature = 1, max_tokens = 128000, stream = false } = req.body;

    // Input validation
    if (!Array.isArray(messages) || messages.length === 0) {
      return res.status(400).json({ error: { message: '"messages" must be a non-empty array', type: 'validation_error' } });
    }
    for (const msg of messages) {
      if (!msg || typeof msg.role !== 'string' || typeof msg.content !== 'string') {
        return res.status(400).json({ error: { message: 'Each message must have a string "role" and "content"', type: 'validation_error' } });
      }
    }
    if (model && typeof model !== 'string') {
      return res.status(400).json({ error: { message: '"model" must be a string', type: 'validation_error' } });
    }
    
    // 支持通过 header 或 body 指定 chat ID，否则使用当前活动的 chat ID
    const chatId = req.headers['x-nexos-chat-id'] || req.body.chat_id || getCurrentChatId();
    if (!isValidUUID(chatId)) {
      return res.status(400).json({ error: { message: 'Invalid or missing chat ID (must be a valid UUID)', type: 'validation_error' } });
    }
    
    // 提取最后一条用户消息
    const lastUserMessage = messages.filter(m => m.role === 'user').pop();
    if (!lastUserMessage) {
      return res.status(400).json({ error: { message: 'No user message found', type: 'validation_error' } });
    }

    // 获取 cookies 并清理
    let cookies = process.env.NEXOS_COOKIES || config.nexos.cookies;
    if (!cookies) {
      return res.status(500).json({ 
        error: { message: 'Server credentials not configured', type: 'config_error' }
      });
    }
    cookies = cookies.replace(/[\r\n]/g, '').trim();

    // 根据请求的模型获取对应的 handler ID
    const requestedModel = model || 'nexos-chat';
    let handlerId = config.modelMapping[requestedModel];
    
    if (!handlerId) {
      handlerId = config.nexos.handlerId;
    }

    // 根据模型调整 max_tokens（Gemini 模型最大支持 65536）
    let adjustedMaxTokens = max_tokens;
    const isGeminiModel = requestedModel.toLowerCase().includes('gemini');
    if (isGeminiModel && max_tokens > 65536) {
      adjustedMaxTokens = 65536;
    }

    // 获取对话历史以获得最新消息 ID
    let lastMessageId = null;
    
    // 检查是否禁用历史记录（通过环境变量或请求参数）
    const disableHistory = process.env.DISABLE_HISTORY === 'true' || req.body.disable_history === true;
    
    if (!disableHistory) {
      try {
        const historyResponse = await axios.get(
          `${config.nexos.baseUrl}/api/chat/${chatId}/history?offset=0`,
          {
            headers: {
              'accept': '*/*',
              'accept-language': 'zh-CN,zh;q=0.9,en;q=0.8',
              'cache-control': 'no-cache',
              'content-type': 'application/json',
              'referer': `${config.nexos.baseUrl}/chat/${chatId}`,
              'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36',
              'cookie': cookies
            }
          }
        );
        
        // 从历史记录中获取最新消息 ID
        if (historyResponse.data && historyResponse.data.items && historyResponse.data.items.length > 0) {
          lastMessageId = historyResponse.data.items[0].id;
        }
      } catch (historyError) {
        console.warn('Failed to fetch history:', historyError.message);
      }
    }

    // 构建 nexos.ai 请求 - 注意：不要给字符串加引号
    const formData = new FormData();
    formData.append('action', 'chat_completion');
    formData.append('chatId', chatId);
    
    const nexosData = {
      handler: {
        id: handlerId,  // 使用根据模型选择的 handler ID
        type: 'model',
        fallbacks: true
      },
      user_message: {
        text: lastUserMessage.content,
        client_metadata: {},
        files: []
      },
      advanced_parameters: {},  // 先创建空对象
      functionalityHeader: 'chat',
      tools: {
        web_search: { enabled: true },
        deep_research: { enabled: false },
        code_interpreter: { enabled: true }
      },
      enabled_integrations: []
    };

    // 只在有值时添加 advanced_parameters
    if (adjustedMaxTokens) {
      nexosData.advanced_parameters.max_completion_tokens = adjustedMaxTokens;
    }
    if (temperature !== undefined && temperature !== 1) {
      nexosData.advanced_parameters.temperature = temperature;
    }
    
    // 如果 advanced_parameters 为空，删除它
    if (Object.keys(nexosData.advanced_parameters).length === 0) {
      delete nexosData.advanced_parameters;
    }

    // 如果获取到了最新消息 ID，添加到请求中
    if (lastMessageId) {
      nexosData.chat = {
        last_message_id: lastMessageId
      };
    }
    
    formData.append('data', JSON.stringify(nexosData));

    // 发送请求到 nexos.ai
    const response = await axios.post(
      `${config.nexos.baseUrl}/api/chat/${chatId}`,
      formData,
      {
        headers: {
          ...formData.getHeaders(),
          'accept': '*/*',
          'accept-language': 'zh-CN,zh;q=0.9,en;q=0.8',
          'cache-control': 'no-cache',
          'origin': config.nexos.baseUrl,
          'referer': `${config.nexos.baseUrl}/chat/${chatId}`,
          'sec-fetch-dest': 'empty',
          'sec-fetch-mode': 'cors',
          'sec-fetch-site': 'same-origin',
          'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36',
          'cookie': cookies
        },
        responseType: stream ? 'stream' : 'json',
        validateStatus: () => true // 接受所有状态码
      }
    );

    // 读取响应数据
    let responseData = response.data;
    if (Buffer.isBuffer(responseData)) {
      responseData = responseData.toString('utf-8');
    } else if (typeof responseData === 'string') {
      // already a string
    } else if (responseData && typeof responseData === 'object' && responseData.read) {
      const chunks = [];
      for await (const chunk of responseData) {
        chunks.push(chunk);
      }
      responseData = Buffer.concat(chunks).toString('utf-8');
    }

    // 尝试解析 JSON
    let parsedData;
    try {
      parsedData = typeof responseData === 'string' ? JSON.parse(responseData) : responseData;
    } catch (e) {
      parsedData = responseData;
    }

    // 检查响应状态
    if (response.status !== 200) {
      console.error('Upstream API error:', response.status);
      return res.status(response.status).json({
        error: {
          message: `Upstream API error (${response.status})`,
          type: 'upstream_error'
        }
      });
    }

    if (stream) {
      // 流式响应 - 解析 SSE 并转换为 OpenAI 格式
      res.setHeader('Content-Type', 'text/event-stream');
      res.setHeader('Cache-Control', 'no-cache');
      res.setHeader('Connection', 'keep-alive');
      
      // 解析 nexos SSE 格式
      const lines = responseData.split('\n');
      let chunksSent = 0;
      let fileMapping = {}; // 存储文件名到 UUID 的映射
      let textBuffer = ''; // 缓冲文本以处理跨块的图片链接
      
      for (const line of lines) {
        // 提取工具结果中的文件信息
        if (line.startsWith('data: ') && !line.includes('[DONE]')) {
          try {
            const jsonData = JSON.parse(line.substring(6));
            
            // 从工具结果中提取文件映射
            if (jsonData.tool_result && jsonData.tool_result.result && jsonData.tool_result.result.results) {
              for (const result of jsonData.tool_result.result.results) {
                if (result.files && result.files.files) {
                  for (const file of result.files.files) {
                    if (file.name && file.file_uuid) {
                      fileMapping[file.name] = file.file_uuid;
                    }
                  }
                }
              }
            }
            
            // content_type 在顶层，不在 content 对象内
            if (jsonData.content && jsonData.content.text && jsonData.content_type === 'text') {
              // 将文本添加到缓冲区
              textBuffer += jsonData.content.text;
              
              // 检查缓冲区是否包含完整的图片链接
              // 如果包含完整的图片链接或者不包含未完成的链接，则处理并发送
              const hasCompleteImageLink = /!\[([^\]]*)\]\(sandbox:\/mnt\/output-data\/[^)]+\)/.test(textBuffer);
              const hasIncompleteImageLink = /!\[([^\]]*)\]\(sandbox:\/mnt\/output-data\/[^)]*$/.test(textBuffer);
              
              if (hasCompleteImageLink || (!hasIncompleteImageLink && textBuffer.length > 0)) {
                // 替换 sandbox 格式的图片链接
                let processedText = textBuffer.replace(
                  /!\[([^\]]*)\]\(sandbox:\/mnt\/output-data\/([^)]+)\)/g,
                  (match, alt, filename) => {
                    const fileUuid = fileMapping[filename];
                    if (fileUuid) {
                      const proxyUrl = `/v1/files/${chatId}/${fileUuid}/download`;
                      return `![${alt}](${proxyUrl})`;
                    }
                    return match;
                  }
                );
                
                // 替换直接的 nexos.ai 链接
                processedText = replaceImageLinks(
                  processedText, 
                  chatId,
                  req.get('host') || `${config.server.host}:${config.server.port}`
                );
                
                // 发送处理后的文本
                if (processedText) {
                  const openaiChunk = {
                    id: `chatcmpl-${generateMessageId()}`,
                    object: 'chat.completion.chunk',
                    created: Math.floor(Date.now() / 1000),
                    model: model || 'nexos-chat',
                    choices: [{
                      index: 0,
                      delta: { content: processedText },
                      finish_reason: null
                    }]
                  };
                  res.write(`data: ${JSON.stringify(openaiChunk)}\n\n`);
                  chunksSent++;
                }
                
                // 清空缓冲区
                textBuffer = '';
              }
            }
          } catch (e) {
            // 忽略解析错误
          }
        }
      }
      
      // 发送剩余的缓冲文本
      if (textBuffer.length > 0) {
        let processedText = textBuffer.replace(
          /!\[([^\]]*)\]\(sandbox:\/mnt\/output-data\/([^)]+)\)/g,
          (match, alt, filename) => {
            const fileUuid = fileMapping[filename];
            if (fileUuid) {
              const proxyUrl = `/v1/files/${chatId}/${fileUuid}/download`;
              return `![${alt}](${proxyUrl})`;
            }
            return match;
          }
        );
        
        processedText = replaceImageLinks(
          processedText,
          chatId,
          req.get('host') || `${config.server.host}:${config.server.port}`
        );
        
        if (processedText) {
          const openaiChunk = {
            id: `chatcmpl-${generateMessageId()}`,
            object: 'chat.completion.chunk',
            created: Math.floor(Date.now() / 1000),
            model: model || 'nexos-chat',
            choices: [{
              index: 0,
              delta: { content: processedText },
              finish_reason: null
            }]
          };
          res.write(`data: ${JSON.stringify(openaiChunk)}\n\n`);
          chunksSent++;
        }
      }
      

      res.write('data: [DONE]\n\n');
      res.end();
    } else {
      // 非流式响应 - 提取所有文本内容
      const lines = responseData.split('\n');
      let fullText = '';
      let textChunks = 0;
      let thinkingChunks = 0;
      let allEvents = [];
      let fileMapping = {}; // 存储文件名到 UUID 的映射
      
      for (const line of lines) {
        if (line.startsWith('event: ')) {
          const eventType = line.substring(7).trim();
          allEvents.push(eventType);
        }
        
        if (line.startsWith('data: ') && !line.includes('[DONE]')) {
          try {
            const jsonData = JSON.parse(line.substring(6));
            
            // 从工具结果中提取文件映射
            if (jsonData.tool_result && jsonData.tool_result.result && jsonData.tool_result.result.results) {
              for (const result of jsonData.tool_result.result.results) {
                if (result.files && result.files.files) {
                  for (const file of result.files.files) {
                    if (file.name && file.file_uuid) {
                      fileMapping[file.name] = file.file_uuid;
                    }
                  }
                }
              }
            }
            
            if (jsonData.content && jsonData.content.text !== undefined) {
              // content_type 在顶层，区分 thinking 和实际文本
              if (jsonData.content_type === 'text' && jsonData.content.text) {
                fullText += jsonData.content.text;
                textChunks++;
              } else if (jsonData.content.thinking) {
                thinkingChunks++;
              }
            }

          } catch (e) {
            // 忽略解析错误
          }
        }
      }
      

      
      // 替换 sandbox 格式的图片链接
      let processedText = fullText.replace(
        /!\[([^\]]*)\]\(sandbox:\/mnt\/output-data\/([^)]+)\)/g,
        (match, alt, filename) => {
          const fileUuid = fileMapping[filename];
          if (fileUuid) {
            const proxyUrl = `/v1/files/${chatId}/${fileUuid}/download`;
            return `![${alt}](${proxyUrl})`;
          }
          return match;
        }
      );
      
      // 替换直接的 nexos.ai 链接
      processedText = replaceImageLinks(
        processedText,
        chatId,
        req.get('host') || `${config.server.host}:${config.server.port}`
      );
      
      res.json({
        id: `chatcmpl-${generateMessageId()}`,
        object: 'chat.completion',
        created: Math.floor(Date.now() / 1000),
        model: model || 'nexos-chat',
        choices: [{
          index: 0,
          message: {
            role: 'assistant',
            content: processedText || 'No response'
          },
          finish_reason: 'stop'
        }],
        usage: {
          prompt_tokens: 0,
          completion_tokens: 0,
          total_tokens: 0
        }
      });
    }
  } catch (error) {
    console.error('Chat completions error:', error.message);
    res.status(500).json({
      error: {
        message: 'Internal server error',
        type: 'api_error'
      }
    });
  }
});

// 辅助函数
function generateMessageId() {
  return crypto.randomUUID();
}

function replaceImageLinks(text, chatId, serverHost) {
  if (!text) return text;
  
  // 替换 sandbox:/mnt/output-data/ 格式的图片链接
  // 从 nexos.ai 的响应中提取 file_uuid
  const sandboxPattern = /!\[([^\]]*)\]\(sandbox:\/mnt\/output-data\/([^)]+)\)/g;
  
  // 这个模式匹配不会直接给我们 file_uuid，我们需要从工具结果中获取
  // 暂时保持原样，因为实际的图片链接会在后续处理中添加
  
  // 替换直接的 nexos.ai 文件下载链接
  const nexosPattern = new RegExp(`${config.nexos.baseUrl}/api/chat/([^/]+)/files/([^/]+)/download`, 'g');
  text = text.replace(nexosPattern, (match, cId, fileId) => {
    return `/v1/files/${cId}/${fileId}/download`;
  });
  
  return text;
}

function extractContent(data) {
  // 根据实际响应格式提取内容
  if (typeof data === 'string') return data;
  if (data.message) return data.message;
  if (data.text) return data.text;
  return JSON.stringify(data);
}

// 创建新对话的端点
app.post('/v1/chat/create', async (req, res) => {
  try {
    // 获取 cookies
    let cookies = process.env.NEXOS_COOKIES || config.nexos.cookies;
    if (!cookies) {
      return res.status(500).json({ 
        error: { message: 'Server credentials not configured', type: 'config_error' }
      });
    }
    cookies = cookies.replace(/[\r\n]/g, '').trim();
    
    // 请求创建新对话
    const response = await axios.get(`${config.nexos.baseUrl}/chat.data`, {
      headers: {
        'accept': '*/*',
        'accept-language': 'zh-CN,zh;q=0.9,en;q=0.8',
        'cache-control': 'no-cache',
        'referer': `${config.nexos.baseUrl}/`,
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36',
        'cookie': cookies
      },
      maxRedirects: 0,
      validateStatus: (status) => status === 302 || status < 400
    });
    
    // 从响应中提取 chat ID
    const responseData = JSON.stringify(response.data);
    const chatIdMatch = responseData.match(/\/chat\/([a-f0-9-]{36})/);
    
    if (chatIdMatch && chatIdMatch[1]) {
      const newChatId = chatIdMatch[1];
      
      // 自动设置为当前活动的 Chat ID
      const autoSwitch = req.body.auto_switch !== false; // 默认自动切换
      if (autoSwitch) {
        setCurrentChatId(newChatId);
      }
      
      res.json({
        success: true,
        chatId: newChatId,
        url: `${config.nexos.baseUrl}/chat/${newChatId}`,
        currentChat: autoSwitch,
        message: autoSwitch 
          ? `New chat created and set as current: ${newChatId}`
          : `New chat created: ${newChatId}. Call POST /v1/chat/switch with chatId to switch to it.`
      });
    } else {
      res.status(500).json({
        error: { message: 'Failed to create new chat', type: 'api_error' }
      });
    }
  } catch (error) {
    console.error('Error creating chat:', error.message);
    res.status(500).json({
      error: {
        message: 'Internal server error',
        type: 'api_error'
      }
    });
  }
});

// 切换当前 Chat ID
app.post('/v1/chat/switch', (req, res) => {
  const { chatId } = req.body;
  
  if (!chatId || !isValidUUID(chatId)) {
    return res.status(400).json({
      error: { message: 'A valid chatId (UUID) is required', type: 'validation_error' }
    });
  }
  
  if (setCurrentChatId(chatId)) {
    res.json({
      success: true,
      chatId: chatId,
      message: `Switched to chat: ${chatId}`
    });
  } else {
    res.status(500).json({
      error: 'Failed to switch chat'
    });
  }
});

// 获取当前 Chat ID
app.get('/v1/chat/current', (req, res) => {
  const currentChatId = getCurrentChatId();
  res.json({
    chatId: currentChatId,
    source: fs.existsSync(CURRENT_CHAT_FILE) ? 'file' : 'config'
  });
});

// 启动服务器
app.listen(config.server.port, config.server.host, () => {
  console.log(`OpenAI compatible API running on http://${config.server.host}:${config.server.port}`);
  console.log(`Models endpoint: http://${config.server.host}:${config.server.port}/v1/models`);
  console.log(`Chat endpoint: http://${config.server.host}:${config.server.port}/v1/chat/completions`);
  console.log(`Create chat endpoint: http://${config.server.host}:${config.server.port}/v1/chat/create`);
  console.log(`Switch chat endpoint: http://${config.server.host}:${config.server.port}/v1/chat/switch`);
  console.log(`Current chat endpoint: http://${config.server.host}:${config.server.port}/v1/chat/current`);
  console.log(`\nCurrent Chat ID: ${getCurrentChatId()}`);
});
