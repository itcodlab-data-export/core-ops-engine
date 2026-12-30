/** Small runtime validators. A wrong or missing required field fails loudly instead of rendering a guess. */
export class ContractError extends Error {
  constructor(readonly path: string, expected: string) {
    super(`Unexpected response from the Control API at "${path}": expected ${expected}.`);
    this.name = "ContractError";
  }
}

export type Parser<T> = (value: unknown, path: string) => T;
export type Infer<P> = P extends Parser<infer T> ? T : never;

export const str: Parser<string> = (v, p) => {
  if (typeof v !== "string") throw new ContractError(p, "text");
  return v;
};
export const num: Parser<number> = (v, p) => {
  if (typeof v !== "number" || !Number.isFinite(v)) throw new ContractError(p, "a number");
  return v;
};
export const bool: Parser<boolean> = (v, p) => {
  if (typeof v !== "boolean") throw new ContractError(p, "true or false");
  return v;
};
export const oneOf =
  <const T extends readonly string[]>(...values: T): Parser<T[number]> =>
  (v, p) => {
    if (typeof v !== "string" || !values.includes(v)) throw new ContractError(p, `one of ${values.join(", ")}`);
    return v;
  };
/** Missing or null becomes null, which the UI shows as "Not reported". A wrong type still throws. */
export const opt =
  <T>(inner: Parser<T>): Parser<T | null> =>
  (v, p) =>
    v === undefined || v === null ? null : inner(v, p);
export const list =
  <T>(inner: Parser<T>): Parser<T[]> =>
  (v, p) => {
    if (!Array.isArray(v)) throw new ContractError(p, "a list");
    return v.map((x, i) => inner(x, `${p}[${i}]`));
  };
export const obj =
  <S extends Record<string, Parser<unknown>>>(shape: S): Parser<{ [K in keyof S]: Infer<S[K]> }> =>
  (v, p) => {
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw new ContractError(p, "an object");
    const src = v as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(shape)) out[key] = shape[key]!(src[key], p ? `${p}.${key}` : key);
    return out as { [K in keyof S]: Infer<S[K]> };
  };
export const literalTrue: Parser<true> = (v, p) => {
  if (v !== true) throw new ContractError(p, "true");
  return v;
};
export const record =
  <T>(inner: Parser<T>): Parser<Record<string, T>> =>
  (v, p) => {
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw new ContractError(p, "an object");
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, inner(x, `${p}.${k}`)]));
  };
