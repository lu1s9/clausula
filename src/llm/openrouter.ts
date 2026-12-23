import { z } from "zod";
import { env } from "../config/env.js";
import type {
  ChatMessage,
  OllamaToolCall,
  OllamaToolDefinition,
  StreamChatResult,
  StructuredChatResult,
  ToolChatResult,
} from "./ollama.js";

function openRouterHeaders(): Record<string, string> {
  if (!env.OPENROUTER_API_KEY) {
    throw new Error(
      "[OpenRouter] Falta OPENROUTER_API_KEY en variables de entorno.",
    );
  }
  return {
    Authorization: `Bearer ${env.OPENROUTER_API_KEY}`,
    "Content-Type": "application/json",
    "HTTP-Referer": env.OPENROUTER_APP_URL,
    "X-Title": env.OPENROUTER_APP_NAME,
  };
}

function stripMarkdownJsonFences(raw: string): string {
  const trimmed = raw.trim();
  const fenced = /^```(?:json)?\s*\r?\n([\s\S]*?)\r?\n```$/i.exec(trimmed);
  return fenced?.[1]?.trim() ?? trimmed;
}

function addAdditionalPropertiesFalse(
  schema: Record<string, unknown>,
): Record<string, unknown> {
  const clone: Record<string, unknown> = { ...schema };
  if (clone.type === "object" && clone.additionalProperties === undefined) {
    clone.additionalProperties = false;
  }
  if (clone.properties && typeof clone.properties === "object") {
    const nextProps: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(
      clone.properties as Record<string, unknown>,
    )) {
      nextProps[k] =
        v && typeof v === "object" && !Array.isArray(v)
          ? addAdditionalPropertiesFalse(v as Record<string, unknown>)
          : v;
    }
    clone.properties = nextProps;
  }
  if (
    clone.items &&
    typeof clone.items === "object" &&
    !Array.isArray(clone.items)
  ) {
    clone.items = addAdditionalPropertiesFalse(
      clone.items as Record<string, unknown>,
    );
  }
  return clone;
}

const OpenRouterEmbedResponseSchema = z.object({
  model: z.string().optional(),
  data: z
    .array(
      z.object({
        index: z.number().int().nonnegative(),
        embedding: z.array(z.number().finite()).min(1),
      }),
    )
    .min(1),
});

/**
 * Genera embeddings vía OpenRouter POST /embeddings (API compatible con OpenAI).
 * Soporta Matryoshka `dimensions` (ej. openai/text-embedding-3-small -> 1024) y
 * valida fail-closed que coincida exactamente con env.EMBED_DIMENSIONS.
 */
export async function openRouterEmbedTexts(
  texts: readonly string[],
): Promise<number[][]> {
  if (texts.length === 0) return [];

  const model = env.OPENROUTER_EMBED_MODEL;
  const supportsDimensions =
    model.includes("text-embedding-3") ||
    model.includes("gemini-embedding") ||
    model.includes("qwen3-embedding");

  const body: Record<string, unknown> = {
    model,
    input: texts,
    ...(supportsDimensions ? { dimensions: env.EMBED_DIMENSIONS } : {}),
  };

  const response = await fetch(`${env.OPENROUTER_BASE_URL}/embeddings`, {
    method: "POST",
    headers: openRouterHeaders(),
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    const errText = await response.text().catch(() => "");
    throw new Error(
      `[OpenRouter] Error HTTP ${response.status} en embeddings '${model}': ${errText.slice(0, 300)}`,
    );
  }

  const parsed = OpenRouterEmbedResponseSchema.parse(await response.json());
  const ordered = [...parsed.data].sort((a, b) => a.index - b.index);

  if (ordered.length !== texts.length) {
    throw new Error(
      `[OpenRouter] Conteo inconsistente de embeddings: esperados ${texts.length}, recibidos ${ordered.length}.`,
    );
  }

  for (const [idx, item] of ordered.entries()) {
    if (item.embedding.length !== env.EMBED_DIMENSIONS) {
      throw new Error(
        `[OpenRouter] Dimensión incompatible en #${idx}: '${model}' devolvió ${item.embedding.length}, pgvector espera ${env.EMBED_DIMENSIONS}.`,
      );
    }
  }

  return ordered.map((item) => item.embedding);
}

const OpenRouterChatResponseSchema = z.object({
  model: z.string().optional(),
  choices: z
    .array(
      z.object({
        message: z.object({
          role: z.string().optional(),
          content: z.string().nullable().optional(),
          tool_calls: z
            .array(
              z.object({
                id: z.string().optional(),
                function: z.object({
                  name: z.string().min(1),
                  arguments: z.union([
                    z.string(),
                    z.record(z.string(), z.unknown()),
                  ]),
                }),
              }),
            )
            .optional(),
        }),
      }),
    )
    .min(1),
  usage: z
    .object({
      prompt_tokens: z.number().int().nonnegative().optional(),
      completion_tokens: z.number().int().nonnegative().optional(),
    })
    .optional(),
});

function serializeMessagesForOpenRouter(messages: readonly ChatMessage[]) {
  return messages.map((m) => {
    if (m.role === "assistant" && m.tool_calls && m.tool_calls.length > 0) {
      return {
        role: "assistant",
        content: m.content || null,
        tool_calls: m.tool_calls.map((tc, idx) => ({
          id: tc.id ?? `call_${idx + 1}`,
          type: "function",
          function: {
            name: tc.function.name,
            arguments: JSON.stringify(tc.function.arguments),
          },
        })),
      };
    }
    if (m.role === "tool") {
      return {
        role: "tool",
        tool_call_id: m.tool_call_id ?? "call_1",
        content: m.content,
      };
    }
    return {
      role: m.role,
      content: m.content,
    };
  });
}

/**
 * Chat estructurado JSON vía OpenRouter POST /chat/completions con validación Zod.
 * Intenta primero `json_schema` estricto y hace fallback automático a `json_object`
 * si el modelo elegido no soporta structured outputs estrictos.
 */
export async function openRouterChatStructured<
  TSchema extends z.ZodTypeAny,
>(options: {
  messages: readonly ChatMessage[];
  schema: TSchema;
  jsonSchema?: Record<string, unknown>;
  model: string;
  temperature?: number;
}): Promise<StructuredChatResult<z.infer<TSchema>>> {
  const startedAt = performance.now();
  const serializedMsgs = serializeMessagesForOpenRouter(options.messages);

  const callApi = async (useStrictSchema: boolean) => {
    const responseFormat =
      useStrictSchema && options.jsonSchema
        ? {
            type: "json_schema",
            json_schema: {
              name: "clausula_response",
              strict: true,
              schema: addAdditionalPropertiesFalse(options.jsonSchema),
            },
          }
        : { type: "json_object" };

    return fetch(`${env.OPENROUTER_BASE_URL}/chat/completions`, {
      method: "POST",
      headers: openRouterHeaders(),
      body: JSON.stringify({
        model: options.model,
        messages: serializedMsgs,
        temperature: options.temperature ?? 0,
        max_tokens: 1800,
        response_format: responseFormat,
      }),
    });
  };

  let response = await callApi(Boolean(options.jsonSchema));
  if (response.status === 400 && options.jsonSchema) {
    // Algunos modelos en OpenRouter no soportan strict json_schema; fallback a json_object
    response = await callApi(false);
  }

  if (!response.ok) {
    const errText = await response.text().catch(() => "");
    throw new Error(
      `[OpenRouter] Error HTTP ${response.status} en '${options.model}': ${errText.slice(0, 300)}`,
    );
  }

  const parsed = OpenRouterChatResponseSchema.parse(await response.json());
  const rawContent = parsed.choices[0]?.message.content ?? "";
  const cleaned = stripMarkdownJsonFences(rawContent);

  let payload: unknown;
  try {
    payload = JSON.parse(cleaned);
  } catch {
    throw new Error(
      `[OpenRouter] Salida de '${options.model}' no es JSON válido: ${cleaned.slice(0, 240)}`,
    );
  }

  const validated = options.schema.parse(payload);
  return {
    data: validated,
    model: parsed.model ?? options.model,
    promptTokens: parsed.usage?.prompt_tokens ?? null,
    completionTokens: parsed.usage?.completion_tokens ?? null,
    durationMs: Math.round(performance.now() - startedAt),
  };
}

/**
 * Tool Calling nativo vía OpenRouter POST /chat/completions.
 */
export async function openRouterChatWithTools(options: {
  messages: readonly ChatMessage[];
  tools: readonly OllamaToolDefinition[];
  model: string;
  temperature?: number;
}): Promise<ToolChatResult> {
  const startedAt = performance.now();
  const body: Record<string, unknown> = {
    model: options.model,
    messages: serializeMessagesForOpenRouter(options.messages),
    temperature: options.temperature ?? 0,
    max_tokens: 2000,
    ...(options.tools.length > 0
      ? { tools: options.tools, tool_choice: "auto" }
      : {}),
  };

  const response = await fetch(`${env.OPENROUTER_BASE_URL}/chat/completions`, {
    method: "POST",
    headers: openRouterHeaders(),
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    const errText = await response.text().catch(() => "");
    throw new Error(
      `[OpenRouter] Error HTTP ${response.status} en Tool Calling '${options.model}': ${errText.slice(0, 300)}`,
    );
  }

  const parsed = OpenRouterChatResponseSchema.parse(await response.json());
  const msg = parsed.choices[0]?.message;

  const toolCalls: OllamaToolCall[] = (msg?.tool_calls ?? []).map((tc, idx) => {
    let argsObj: Record<string, unknown> = {};
    if (typeof tc.function.arguments === "string") {
      try {
        const parsedArgs: unknown = JSON.parse(tc.function.arguments);
        if (
          parsedArgs &&
          typeof parsedArgs === "object" &&
          !Array.isArray(parsedArgs)
        ) {
          argsObj = parsedArgs as Record<string, unknown>;
        }
      } catch {
        argsObj = {};
      }
    } else {
      argsObj = tc.function.arguments;
    }

    return {
      id: tc.id ?? `call_${idx + 1}`,
      function: {
        name: tc.function.name,
        arguments: argsObj,
      },
    };
  });

  return {
    content: msg?.content ?? "",
    toolCalls,
    model: parsed.model ?? options.model,
    promptTokens: parsed.usage?.prompt_tokens ?? null,
    completionTokens: parsed.usage?.completion_tokens ?? null,
    durationMs: Math.round(performance.now() - startedAt),
  };
}

/**
 * Streaming SSE vía OpenRouter para medir TTFT en CLI/demos.
 */
export async function openRouterChatStream(options: {
  messages: readonly ChatMessage[];
  onToken: (token: string) => void;
  model: string;
  temperature?: number;
}): Promise<StreamChatResult> {
  const startedAt = performance.now();
  const response = await fetch(`${env.OPENROUTER_BASE_URL}/chat/completions`, {
    method: "POST",
    headers: openRouterHeaders(),
    body: JSON.stringify({
      model: options.model,
      messages: serializeMessagesForOpenRouter(options.messages),
      temperature: options.temperature ?? 0,
      stream: true,
    }),
  });

  if (!response.ok || !response.body) {
    const errText = await response.text().catch(() => "");
    throw new Error(
      `[OpenRouter] Error HTTP ${response.status} en streaming '${options.model}': ${errText.slice(0, 300)}`,
    );
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let fullText = "";
  let ttftMs: number | null = null;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;

    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line.startsWith("data:")) continue;
      const dataStr = line.slice(5).trim();
      if (dataStr === "[DONE]" || dataStr.length === 0) continue;

      try {
        const chunk = JSON.parse(dataStr) as {
          choices?: Array<{ delta?: { content?: string } }>;
        };
        const delta = chunk.choices?.[0]?.delta?.content ?? "";
        if (delta.length > 0) {
          if (ttftMs === null) {
            ttftMs = Math.round(performance.now() - startedAt);
          }
          fullText += delta;
          options.onToken(delta);
        }
      } catch {
        // Ignorar líneas SSE no JSON (ej. keep-alive comments)
      }
    }
  }

  return {
    text: fullText,
    model: options.model,
    ttftMs,
    durationMs: Math.round(performance.now() - startedAt),
    promptTokens: null,
    completionTokens: null,
  };
}
