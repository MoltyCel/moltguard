// Compares an answer with the schema the OpenAPI document gives for it. Used by
// the tests of openapi-prediction-answers.md and openapi-wallet-answers.md.

export type Schema = {
  $ref?: string; type?: string | string[]; enum?: unknown[]; format?: string;
  required?: string[]; properties?: Record<string, Schema>; items?: Schema;
};
export type Operation = { responses: Record<string, { content?: Record<string, { schema?: Schema }> }> };
export type Document = { paths: Record<string, Record<string, Operation>>; components: { schemas: Record<string, Schema> } };

/** The document as it is served. Loaded on call: the import reads the signing key, which a test sets first. */
export async function servedDocument(): Promise<Document> {
  const { default: openapi } = await import('../routes/openapi.js');
  return await (await openapi.request('/openapi.json')).json() as Document;
}

export const typeOf = (v: unknown) => (v === null ? 'null' : Array.isArray(v) ? 'array' : typeof v);
export const under = (at: string, key: string) => (at ? `${at}.${key}` : key);

export function comparison(schemas: Record<string, Schema>) {
  const resolve = (s: Schema): Schema => (s.$ref ? resolve(schemas[s.$ref.split('/').pop()!]) : s);

  /**
   * Where `value` departs from `schema`: a field the schema does not name, a
   * required field that is missing, another type. A schema without `properties`
   * leaves the fields of that object open. `seen` collects the schema fields met.
   */
  function departures(schema: Schema, value: unknown, seen: Set<string>, at = ''): string[] {
    const s = resolve(schema);
    const types = [s.type ?? []].flat();
    const type = typeOf(value);
    if (!types.includes(type) && !(types.includes('integer') && Number.isInteger(value))) {
      return [`${at || 'answer'}: ${type}, described as ${types.join('|')}`];
    }
    if (value === null) return [];
    if (s.enum && !s.enum.includes(value)) return [`${at}: ${value} is not in the enum`];
    if (s.format === 'date-time' && !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(String(value))) return [`${at}: not a date-time`];
    if (Array.isArray(value)) return value.flatMap((v) => departures(s.items ?? {}, v, seen, `${at}[]`));
    if (type !== 'object' || !s.properties) return [];
    const fields = value as Record<string, unknown>;
    const found = (s.required ?? []).filter((k) => !(k in fields)).map((k) => `${under(at, k)}: required, missing`);
    for (const [k, v] of Object.entries(fields)) {
      const name = under(at, k);
      if (s.properties[k]) {
        seen.add(name);
        found.push(...departures(s.properties[k], v, seen, name));
      } else found.push(`${name}: not described`);
    }
    return found;
  }

  /** Every field a schema names, as a path. */
  function described(schema: Schema, at = ''): string[] {
    const s = resolve(schema);
    if (s.items) return described(s.items, `${at}[]`);
    return Object.entries(s.properties ?? {}).flatMap(([k, v]) => [under(at, k), ...described(v, under(at, k))]);
  }

  return { departures, described };
}
