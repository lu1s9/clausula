import { z } from "zod";

export const RoleSchema = z.enum(["empleado", "auditor", "ciso"]);
export type Role = z.infer<typeof RoleSchema>;

export const ClassificationSchema = z.enum([
  "public",
  "internal",
  "confidential",
]);
export type Classification = z.infer<typeof ClassificationSchema>;

export const DocumentStatusSchema = z.enum(["active", "superseded", "draft"]);
export type DocumentStatus = z.infer<typeof DocumentStatusSchema>;

/**
 * Contrato estricto para el frontmatter YAML de cualquier documento GRC.
 * Aplica Fail-Closed Design: si falta un metadato de seguridad o hay una
 * inconsistencia entre clasificación y roles, la ingesta falla explícitamente.
 */
export const DocumentFrontmatterSchema = z
  .object({
    docId: z.string().min(2).regex(/^[a-z0-9-]+$/),
    title: z.string().min(3),
    framework: z.string().min(2),
    version: z.string().min(1),
    status: DocumentStatusSchema,
    effectiveDate: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/, "Debe usar formato ISO YYYY-MM-DD"),
    classification: ClassificationSchema,
    allowedRoles: z.array(RoleSchema).min(1),
    sourceUrl: z.string().url().nullable().optional(),
  })
  .superRefine((data, ctx) => {
    // Regla Fail-Closed: un documento confidencial no puede otorgar acceso al rol general "empleado"
    if (
      data.classification === "confidential" &&
      data.allowedRoles.includes("empleado")
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["allowedRoles"],
        message:
          "Violación de política ACL: un documento 'confidential' no puede incluir el rol 'empleado'.",
      });
    }
  });

export type DocumentFrontmatter = z.infer<typeof DocumentFrontmatterSchema>;

export interface ParsedGrcDocument {
  filePath: string;
  frontmatter: DocumentFrontmatter;
  body: string;
}

export const GrcChunkSchema = z.object({
  chunkId: z.string().min(1),
  docId: z.string().min(1),
  title: z.string().min(1),
  framework: z.string().min(1),
  version: z.string().min(1),
  status: DocumentStatusSchema,
  effectiveDate: z.string(),
  classification: ClassificationSchema,
  allowedRoles: z.array(RoleSchema).min(1),
  clauseId: z.string().nullable(),
  sectionPath: z.string().min(1),
  chunkIndex: z.number().int().nonnegative(),
  pageNumber: z.number().int().positive().nullable().default(null),
  sourceUrl: z.string().url().nullable().default(null),
  content: z.string().min(1),
  contextualizedContent: z.string().min(1),
  charCount: z.number().int().positive(),
  estimatedTokens: z.number().int().positive(),
  contentHash: z.string().length(64),
});

export type GrcChunk = z.infer<typeof GrcChunkSchema>;
