import { operations } from './cmd-operations.mjs';
import { createBashToolDefinition } from './pi/dist/core/tools/bash.js';

export default function register(pi) {
  const id = process.env.PI_SAFE_MODEL;
  if (id) pi.registerProvider('company', {
    baseUrl:'https://pi-safe.invalid/v1', api:'openai-completions', apiKey:'broker',
    models:[{id,name:id,reasoning:false,input:['text'],cost:{input:0,output:0,cacheRead:0,cacheWrite:0},
      contextWindow:128000,maxTokens:8192}]
  });
  const tool = createBashToolDefinition(process.cwd(), {operations});
  pi.registerTool({
    ...tool,
    description: 'Execute a Windows cmd.exe command in the workspace.',
    promptSnippet: 'Execute Windows cmd.exe commands. Use cmd syntax.',
  });
  pi.on('user_bash', () => ({operations}));
}
