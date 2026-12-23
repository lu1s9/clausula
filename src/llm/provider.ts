import type { z } from "zod";
import { env } from "../config/env.js";
import {
  chatStream as ollamaChatStream,
  chatStructured as ollamaChatStructured,
  chatWithTools as ollamaChatWithTools,
  embedTexts as ollamaEmbedTexts,
  type ChatMessage,
  type OllamaToolCall,
  type OllamaToolDefinition,
  type StreamChatResult,
  type StructuredChatResult,
  type ToolChatResult,
} from "./ollama.js";
import {
  openRouterChatStream,
  openRouterChatStructured,
  openRouterChatWithTools,
  openRouterEmbedTexts,
} from "./openrouter.js";

export type {
  ChatMessage,
  OllamaToolCall,
  OllamaToolDefinition,
  StreamChatResult,
  StructuredChatResult,
  ToolChatResult,
};

export type ChatPurpose = "chat" | "judge" | "rerank";

/**
 * Router unificado de Embeddings (Ollama local | OpenRouter nube).
 */
export async function embedTexts(texts: readonly string[]): Promise<number[][]> {
  if (env.resolvedEmbedProvider === "openrouter") {
    return openRouterEmbedTexts(texts);
  }
  return ollamaEmbedTexts(texts);
}

export async function embedQuery(query: string): Promise<number[]> {
  const [vector] = await embedTexts([query]);
  if (!vector) {
    throw new Error("[LLM Provider] No se recibió vector para la consulta.");
  }
  return vector;
}

/**
 * Router unificado de Chat JSON estructurado.
 * Cuando purpose === "judge", usa JUDGE_PROVIDER + activeJudgeModel para evitar Self-Preference Bias.
 */
export async function chatStructured<TSchema extends z.ZodTypeAny>(options: {
  messages: readonly ChatMessage[];
  schema: TSchema;
  jsonSchema?: Record<string, unknown>;
  model?: string;
  temperature?: number;
  purpose?: ChatPurpose;
}): Promise<StructuredChatResult<z.infer<TSchema>>> {
  const purpose = options.purpose ?? "chat";
  const provider =
    purpose === "judge" ? env.resolvedJudgeProvider : env.LLM_PROVIDER;

  if (provider === "openrouter") {
    const model =
      options.model ??
      (purpose === "judge"
        ? env.OPENROUTER_JUDGE_MODEL
        : env.OPENROUTER_CHAT_MODEL);
    return openRouterChatStructured({
      messages: options.messages,
      schema: options.schema,
      model,
      ...(options.jsonSchema !== undefined
        ? { jsonSchema: options.jsonSchema }
        : {}),
      ...(options.temperature !== undefined
        ? { temperature: options.temperature }
        : {}),
    });
  }

  return ollamaChatStructured({
    messages: options.messages,
    schema: options.schema,
    ...(options.jsonSchema !== undefined
      ? { jsonSchema: options.jsonSchema }
      : {}),
    ...(options.model !== undefined ? { model: options.model } : {}),
    ...(options.temperature !== undefined
      ? { temperature: options.temperature }
      : {}),
  });
}

/**
 * Router unificado de Tool Calling (Agentic RAG).
 */
export async function chatWithTools(options: {
  messages: readonly ChatMessage[];
  tools: readonly OllamaToolDefinition[];
  model?: string;
  temperature?: number;
}): Promise<ToolChatResult> {
  if (env.LLM_PROVIDER === "openrouter") {
    return openRouterChatWithTools({
      messages: options.messages,
      tools: options.tools,
      model: options.model ?? env.OPENROUTER_CHAT_MODEL,
      ...(options.temperature !== undefined
        ? { temperature: options.temperature }
        : {}),
    });
  }

  return ollamaChatWithTools(options);
}

/**
 * Router unificado de Streaming (TTFT).
 */
export async function chatStream(options: {
  messages: readonly ChatMessage[];
  onToken: (token: string) => void;
  model?: string;
  temperature?: number;
}): Promise<StreamChatResult> {
  if (env.LLM_PROVIDER === "openrouter") {
    return openRouterChatStream({
      messages: options.messages,
      onToken: options.onToken,
      model: options.model ?? env.OPENROUTER_CHAT_MODEL,
      ...(options.temperature !== undefined
        ? { temperature: options.temperature }
        : {}),
    });
  }

  return ollamaChatStream(options);
}
