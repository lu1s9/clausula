import { existsSync } from "node:fs";
import path from "node:path";
import { z } from "zod";

const envFilePath = path.resolve(process.cwd(), ".env");
if (existsSync(envFilePath)) {
  process.loadEnvFile(envFilePath);
}

const ProviderSchema = z.enum(["ollama", "openrouter"]);
export type LlmProviderName = z.infer<typeof ProviderSchema>;

const emptyToUndefined = (val: unknown) =>
  typeof val === "string" && val.trim() === "" ? undefined : val;

const EnvSchema = z
  .object({
    NODE_ENV: z
      .enum(["development", "test", "production"])
      .default("development"),

    // DB: Neon (DATABASE_URL) o Docker local (POSTGRES_*)
    DATABASE_URL: z.preprocess(emptyToUndefined, z.string().url().optional()),
    POSTGRES_HOST: z.string().min(1).default("127.0.0.1"),
    POSTGRES_PORT: z.coerce.number().int().positive().default(5433),
    POSTGRES_USER: z.string().min(1).default("clausula"),
    POSTGRES_PASSWORD: z.string().default("clausula_dev_only"),
    POSTGRES_DB: z.string().min(1).default("clausula"),

    // Proveedores duales (ollama | openrouter)
    LLM_PROVIDER: ProviderSchema.default("ollama"),
    EMBED_PROVIDER: z.preprocess(emptyToUndefined, ProviderSchema.optional()),
    JUDGE_PROVIDER: z.preprocess(emptyToUndefined, ProviderSchema.optional()),

    EMBED_DIMENSIONS: z.coerce
      .number()
      .int()
      .positive()
      .default(
        Number(process.env.OLLAMA_EMBED_DIMENSIONS ?? 1024),
      ),

    // Ollama local
    OLLAMA_BASE_URL: z.string().url().default("http://127.0.0.1:11434"),
    OLLAMA_EMBED_MODEL: z.string().min(1).default("bge-m3"),
    OLLAMA_EMBED_DIMENSIONS: z.coerce.number().int().positive().default(1024),
    OLLAMA_CHAT_MODEL: z.string().min(1).default("qwen2.5:7b"),

    // OpenRouter (API compatible con OpenAI)
    OPENROUTER_API_KEY: z.preprocess(
      emptyToUndefined,
      z.string().min(10).optional(),
    ),
    OPENROUTER_BASE_URL: z
      .string()
      .url()
      .default("https://openrouter.ai/api/v1"),
    OPENROUTER_EMBED_MODEL: z
      .string()
      .min(1)
      .default("openai/text-embedding-3-small"),
    OPENROUTER_CHAT_MODEL: z
      .string()
      .min(1)
      .default("google/gemini-3.5-flash-lite"),
    OPENROUTER_JUDGE_MODEL: z
      .string()
      .min(1)
      .default("anthropic/claude-haiku-5.5"),
    OPENROUTER_APP_URL: z.string().url().default("http://127.0.0.1:3000"),
    OPENROUTER_APP_NAME: z.string().min(1).default("Clausula GRC RAG"),

    // Firma HMAC-SHA256 de cookies de sesión
    SESSION_SECRET: z
      .string()
      .min(32, "SESSION_SECRET debe tener al menos 32 caracteres.")
      .default("clausula_local_dev_session_secret_change_in_prod_32chars"),

    // Rate Limiting + Circuit Breaker diario (Upstash Redis en producción; memoria en local)
    UPSTASH_REDIS_REST_URL: z.preprocess(
      emptyToUndefined,
      z.string().url().optional(),
    ),
    UPSTASH_REDIS_REST_TOKEN: z.preprocess(
      emptyToUndefined,
      z.string().min(10).optional(),
    ),
    RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().positive().default(10),
    RATE_LIMIT_WINDOW_SECONDS: z.coerce.number().int().positive().default(600),
    DAILY_GLOBAL_BUDGET_REQUESTS: z.coerce
      .number()
      .int()
      .positive()
      .default(250),

    // Caché exacta por rol (Upstash Redis / memoria) y umbral de relevancia RAG
    QUERY_CACHE_TTL_SECONDS: z.coerce
      .number()
      .int()
      .nonnegative()
      .default(86400),
    MIN_VECTOR_SIMILARITY: z.coerce.number().min(0).max(1).default(0.34),
  })
  .superRefine((data, ctx) => {
    const embedProv = data.EMBED_PROVIDER ?? data.LLM_PROVIDER;
    const judgeProv = data.JUDGE_PROVIDER ?? data.LLM_PROVIDER;
    const usesOpenRouter =
      data.LLM_PROVIDER === "openrouter" ||
      embedProv === "openrouter" ||
      judgeProv === "openrouter";

    if (usesOpenRouter && !data.OPENROUTER_API_KEY) {
      ctx.addIssue({
        code: "custom",
        path: ["OPENROUTER_API_KEY"],
        message:
          "OPENROUTER_API_KEY es obligatoria cuando LLM_PROVIDER, EMBED_PROVIDER o JUDGE_PROVIDER es 'openrouter'.",
      });
    }

    const isHostedProd =
      process.env.VERCEL === "1" ||
      process.env.REQUIRE_PROD_SECRETS === "true";
    if (isHostedProd && data.SESSION_SECRET.includes("local_dev")) {
      ctx.addIssue({
        code: "custom",
        path: ["SESSION_SECRET"],
        message:
          "Debes definir un SESSION_SECRET aleatorio seguro en producción (nunca el valor por defecto de desarrollo).",
      });
    }
  });

const parsedEnv = EnvSchema.parse(process.env);

export const env = {
  ...parsedEnv,
  resolvedEmbedProvider: (parsedEnv.EMBED_PROVIDER ??
    parsedEnv.LLM_PROVIDER) as LlmProviderName,
  resolvedJudgeProvider: (parsedEnv.JUDGE_PROVIDER ??
    parsedEnv.LLM_PROVIDER) as LlmProviderName,
  activeEmbedModel:
    (parsedEnv.EMBED_PROVIDER ?? parsedEnv.LLM_PROVIDER) === "openrouter"
      ? parsedEnv.OPENROUTER_EMBED_MODEL
      : parsedEnv.OLLAMA_EMBED_MODEL,
  activeChatModel:
    parsedEnv.LLM_PROVIDER === "openrouter"
      ? parsedEnv.OPENROUTER_CHAT_MODEL
      : parsedEnv.OLLAMA_CHAT_MODEL,
  activeJudgeModel:
    (parsedEnv.JUDGE_PROVIDER ?? parsedEnv.LLM_PROVIDER) === "openrouter"
      ? parsedEnv.OPENROUTER_JUDGE_MODEL
      : parsedEnv.OLLAMA_CHAT_MODEL,
};

export type AppEnv = typeof env;
