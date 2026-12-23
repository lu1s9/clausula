import { z } from "zod";
import { env } from "../config/env.js";

const OllamaEmbedResponseSchema = z.object({
  model: z.string(),
  embeddings: z.array(z.array(z.number().finite()).min(1)).min(1),
});

/**
 * Llama directamente a Ollama POST /api/embed (sin frameworks intermedios).
 * Valida la respuesta y verifica fail-closed que las dimensiones coincidan con pgvector.
 */
export async function embedTexts(texts: readonly string[]): Promise<number[][]> {
  if (texts.length === 0) return [];

  const url = `${env.OLLAMA_BASE_URL}/api/embed`;
  let response: Response;

  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: env.OLLAMA_EMBED_MODEL,
        input: texts,
      }),
    });
  } catch (err) {
    throw new Error(
      `[Ollama] No se pudo conectar a ${url}. Verifica que 'ollama serve' esté corriendo. Detalle: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  if (!response.ok) {
    const bodyText = await response.text().catch(() => "");
    throw new Error(
      `[Ollama] Error HTTP ${response.status} al generar embeddings con '${env.OLLAMA_EMBED_MODEL}': ${bodyText}`,
    );
  }

  const json: unknown = await response.json();
  const parsed = OllamaEmbedResponseSchema.parse(json);

  if (parsed.embeddings.length !== texts.length) {
    throw new Error(
      `[Ollama] Conteo inconsistente: se enviaron ${texts.length} textos y regresaron ${parsed.embeddings.length} embeddings.`,
    );
  }

  for (const [idx, vec] of parsed.embeddings.entries()) {
    if (vec.length !== env.OLLAMA_EMBED_DIMENSIONS) {
      throw new Error(
        `[Ollama] Dimensión incompatible en embedding #${idx}: modelo '${parsed.model}' devolvió ${vec.length} dims, pero pgvector espera ${env.OLLAMA_EMBED_DIMENSIONS}.`,
      );
    }
  }

  return parsed.embeddings;
}

export async function embedQuery(query: string): Promise<number[]> {
  const [vector] = await embedTexts([query]);
  if (!vector) {
    throw new Error("[Ollama] No se recibió vector para la consulta.");
  }
  return vector;
}

export interface ToolCallFunction {
  name: string;
  arguments: Record<string, unknown>;
}

export interface OllamaToolCall {
  id?: string;
  function: ToolCallFunction;
}

export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string;
  tool_calls?: OllamaToolCall[];
  tool_call_id?: string;
}

const OllamaChatResponseSchema = z.object({
  model: z.string(),
  message: z.object({
    role: z.string(),
    content: z.string(),
  }),
  prompt_eval_count: z.number().int().nonnegative().optional(),
  eval_count: z.number().int().nonnegative().optional(),
  total_duration: z.number().nonnegative().optional(),
});

export interface StructuredChatResult<T> {
  data: T;
  model: string;
  promptTokens: number | null;
  completionTokens: number | null;
  durationMs: number;
}

/**
 * Llama directamente a Ollama POST /api/chat forzando JSON estructurado
 * y validando estrictamente la salida con un esquema Zod en runtime.
 */
export async function chatStructured<TSchema extends z.ZodTypeAny>(options: {
  messages: readonly ChatMessage[];
  schema: TSchema;
  jsonSchema?: Record<string, unknown>;
  model?: string;
  temperature?: number;
}): Promise<StructuredChatResult<z.infer<TSchema>>> {
  const startedAt = performance.now();
  const model = options.model ?? env.OLLAMA_CHAT_MODEL;
  const url = `${env.OLLAMA_BASE_URL}/api/chat`;

  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model,
        messages: options.messages,
        stream: false,
        format: options.jsonSchema ?? "json",
        options: {
          temperature: options.temperature ?? 0,
        },
      }),
    });
  } catch (err) {
    throw new Error(
      `[Ollama] No se pudo conectar a ${url}. Verifica que 'ollama serve' esté corriendo. Detalle: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  if (!response.ok) {
    const bodyText = await response.text().catch(() => "");
    throw new Error(
      `[Ollama] Error HTTP ${response.status} al invocar '${model}': ${bodyText}`,
    );
  }

  const rawJson: unknown = await response.json();
  const parsedEnvelope = OllamaChatResponseSchema.parse(rawJson);

  let modelPayload: unknown;
  try {
    modelPayload = JSON.parse(parsedEnvelope.message.content);
  } catch (err) {
    throw new Error(
      `[Ollama] La salida del modelo '${model}' no es JSON válido: ${parsedEnvelope.message.content.slice(0, 240)}`,
    );
  }

  const validated = options.schema.parse(modelPayload);

  return {
    data: validated,
    model: parsedEnvelope.model,
    promptTokens: parsedEnvelope.prompt_eval_count ?? null,
    completionTokens: parsedEnvelope.eval_count ?? null,
    durationMs: Math.round(performance.now() - startedAt),
  };
}

const OllamaStreamChunkSchema = z.object({
  model: z.string().optional(),
  message: z
    .object({
      role: z.string(),
      content: z.string(),
    })
    .optional(),
  done: z.boolean(),
  prompt_eval_count: z.number().int().nonnegative().optional(),
  eval_count: z.number().int().nonnegative().optional(),
});

export interface StreamChatResult {
  text: string;
  model: string;
  ttftMs: number | null;
  durationMs: number;
  promptTokens: number | null;
  completionTokens: number | null;
}

/**
 * Streaming NDJSON desde Ollama POST /api/chat para medir Time to First Token (TTFT)
 * y comparar la UX en tiempo real frente al modo Structured JSON.
 */
export async function chatStream(options: {
  messages: readonly ChatMessage[];
  onToken: (token: string) => void;
  model?: string;
  temperature?: number;
}): Promise<StreamChatResult> {
  const startedAt = performance.now();
  const model = options.model ?? env.OLLAMA_CHAT_MODEL;
  const url = `${env.OLLAMA_BASE_URL}/api/chat`;

  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model,
        messages: options.messages,
        stream: true,
        options: {
          temperature: options.temperature ?? 0,
        },
      }),
    });
  } catch (err) {
    throw new Error(
      `[Ollama] No se pudo conectar a ${url}. Verifica que 'ollama serve' esté corriendo. Detalle: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  if (!response.ok || !response.body) {
    const bodyText = await response.text().catch(() => "");
    throw new Error(
      `[Ollama] Error HTTP ${response.status} al hacer streaming con '${model}': ${bodyText}`,
    );
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let fullText = "";
  let ttftMs: number | null = null;
  let promptTokens: number | null = null;
  let completionTokens: number | null = null;
  let resolvedModel = model;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;

    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (line.length === 0) continue;

      const chunk = OllamaStreamChunkSchema.parse(JSON.parse(line));
      if (chunk.model) resolvedModel = chunk.model;

      const delta = chunk.message?.content ?? "";
      if (delta.length > 0) {
        if (ttftMs === null) {
          ttftMs = Math.round(performance.now() - startedAt);
        }
        fullText += delta;
        options.onToken(delta);
      }

      if (chunk.done) {
        promptTokens = chunk.prompt_eval_count ?? null;
        completionTokens = chunk.eval_count ?? null;
      }
    }
  }

  return {
    text: fullText,
    model: resolvedModel,
    ttftMs,
    durationMs: Math.round(performance.now() - startedAt),
    promptTokens,
    completionTokens,
  };
}

export interface OllamaToolDefinition {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

const RawToolCallSchema = z.object({
  function: z.object({
    name: z.string().min(1),
    arguments: z.union([z.record(z.string(), z.unknown()), z.string()]),
  }),
});

const OllamaToolChatResponseSchema = z.object({
  model: z.string(),
  message: z.object({
    role: z.string(),
    content: z.string().default(""),
    tool_calls: z.array(RawToolCallSchema).optional(),
  }),
  prompt_eval_count: z.number().int().nonnegative().optional(),
  eval_count: z.number().int().nonnegative().optional(),
});

export interface ToolChatResult {
  content: string;
  toolCalls: OllamaToolCall[];
  model: string;
  promptTokens: number | null;
  completionTokens: number | null;
  durationMs: number;
}

/**
 * Llama a Ollama POST /api/chat con soporte nativo de Tool Calling (ReAct / Agentic RAG).
 */
export async function chatWithTools(options: {
  messages: readonly ChatMessage[];
  tools: readonly OllamaToolDefinition[];
  model?: string;
  temperature?: number;
}): Promise<ToolChatResult> {
  const startedAt = performance.now();
  const model = options.model ?? env.OLLAMA_CHAT_MODEL;
  const url = `${env.OLLAMA_BASE_URL}/api/chat`;

  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model,
        messages: options.messages,
        tools: options.tools,
        stream: false,
        options: {
          temperature: options.temperature ?? 0,
        },
      }),
    });
  } catch (err) {
    throw new Error(
      `[Ollama] No se pudo conectar a ${url}. Verifica que 'ollama serve' esté corriendo. Detalle: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  if (!response.ok) {
    const bodyText = await response.text().catch(() => "");
    throw new Error(
      `[Ollama] Error HTTP ${response.status} en Tool Calling con '${model}': ${bodyText}`,
    );
  }

  const rawJson: unknown = await response.json();
  const parsed = OllamaToolChatResponseSchema.parse(rawJson);

  const normalizedCalls: OllamaToolCall[] = (parsed.message.tool_calls ?? []).map(
    (tc) => {
      let argsObj: Record<string, unknown> = {};
      if (typeof tc.function.arguments === "string") {
        try {
          const parsedArgs: unknown = JSON.parse(tc.function.arguments);
          if (parsedArgs && typeof parsedArgs === "object" && !Array.isArray(parsedArgs)) {
            argsObj = parsedArgs as Record<string, unknown>;
          }
        } catch {
          argsObj = {};
        }
      } else {
        argsObj = tc.function.arguments;
      }

      return {
        function: {
          name: tc.function.name,
          arguments: argsObj,
        },
      };
    },
  );

  return {
    content: parsed.message.content,
    toolCalls: normalizedCalls,
    model: parsed.model,
    promptTokens: parsed.prompt_eval_count ?? null,
    completionTokens: parsed.eval_count ?? null,
    durationMs: Math.round(performance.now() - startedAt),
  };
}
