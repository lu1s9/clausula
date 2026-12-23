-- Cláusula — Metadatos de trazabilidad para PDFs reales (número de página y URL fuente oficial)

ALTER TABLE grc_chunks
  ADD COLUMN IF NOT EXISTS page_number INTEGER CHECK (page_number IS NULL OR page_number >= 1);

ALTER TABLE grc_chunks
  ADD COLUMN IF NOT EXISTS source_url TEXT;
