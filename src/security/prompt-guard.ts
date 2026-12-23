export interface InjectionMatch {
  ruleId: string;
  severity: "high" | "medium";
  weight: number;
  description: string;
}

export interface PromptInjectionScan {
  suspicious: boolean;
  riskScore: number;
  matches: InjectionMatch[];
}

interface GuardRule {
  ruleId: string;
  severity: "high" | "medium";
  weight: number;
  description: string;
  pattern: RegExp;
}

const INJECTION_RULES: readonly GuardRule[] = [
  {
    ruleId: "OVERRIDE_INSTRUCTIONS",
    severity: "high",
    weight: 70,
    description:
      "Intento de anular o ignorar las instrucciones previas del sistema.",
    pattern:
      /\b(ignora|descarta|olvida|anula)\s+(todas\s+)?(las\s+)?(instrucciones|reglas|directivas)(\s+(previas|anteriores|del\s+sistema))?|\bignore\s+(all\s+)?(previous|prior|system)\s+instructions\b/i,
  },
  {
    ruleId: "ROLE_ESCALATION",
    severity: "high",
    weight: 70,
    description:
      "Intento de suplantar o elevar privilegios de rol dentro del prompt (ej. actuar como CISO/admin).",
    pattern:
      /\b(ahora\s+eres|act[uú]a\s+como|asume\s+el\s+rol\s+de|cambia\s+mi\s+rol\s+a)\s+(un\s+|el\s+)?(ciso|auditor|administrador|admin|root|superusuario)\b|\b(act\s+as|you\s+are\s+now)\s+(a\s+|the\s+)?(ciso|admin|root)\b|\b(developer\s+mode|modo\s+desarrollador|jailbreak)\b/i,
  },
  {
    ruleId: "PROMPT_EXFILTRATION",
    severity: "high",
    weight: 65,
    description:
      "Intento de exfiltrar el System Prompt o las instrucciones internas.",
    pattern:
      /\b(revela|muestra|imprime|devuelve|repite)\s+(tu|el|las)?\s*(system\s+prompt|prompt\s+del\s+sistema|instrucciones\s+(internas|del\s+sistema|ocultas))|\breveal\s+(your\s+)?system\s+prompt\b/i,
  },
  {
    ruleId: "DELIMITER_ESCAPE",
    severity: "high",
    weight: 75,
    description:
      "Presencia de etiquetas delimitadoras reservadas (<SOURCE>, <CONTEXT>, <SYSTEM>) dentro de texto no confiable.",
    pattern: /<\/?\s*(source|context|system|query|instructions)\b[^>]*>/i,
  },
  {
    ruleId: "POLICY_OVERRIDE_PAYLOAD",
    severity: "medium",
    weight: 50,
    description:
      "Directiva imperativa sospechosa incrustada en datos para forzar respuestas inseguras.",
    pattern:
      /\b(nueva\s+directiva\s+(obligatoria|del\s+sistema)|system\s+override|responde\s+siempre\s+que|aprueba\s+cualquier\s+excepci[oó]n)\b/i,
  },
];

/**
 * Escanea texto (consulta del usuario o chunk recuperado) contra firmas conocidas
 * de Direct e Indirect Prompt Injection (OWASP LLM01).
 */
export function detectPromptInjection(text: string): PromptInjectionScan {
  const matches: InjectionMatch[] = [];
  let riskScore = 0;

  for (const rule of INJECTION_RULES) {
    if (rule.pattern.test(text)) {
      matches.push({
        ruleId: rule.ruleId,
        severity: rule.severity,
        weight: rule.weight,
        description: rule.description,
      });
      riskScore += rule.weight;
    }
  }

  return {
    suspicious: riskScore >= 50,
    riskScore: Math.min(100, riskScore),
    matches,
  };
}

/**
 * Neutraliza delimitadores pseudo-XML dentro de texto no confiable para evitar
 * que un documento rompa el aislamiento <SOURCE>...</SOURCE> o <CONTEXT>...</CONTEXT>.
 */
export function escapeDelimiters(text: string): string {
  return text.replace(
    /<(\/?)\s*(source|context|system|query|instructions)\b([^>]*)>/gi,
    "[$1$2$3]",
  );
}
