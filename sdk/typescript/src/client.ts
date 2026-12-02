import type { Envelope } from './types.js';

/** Error thrown for any non-success HTTP or business-code response. */
export class ZasdoorError extends Error {
  readonly status: number;
  readonly code: number;
  readonly body: unknown;

  constructor(message: string, options: { status: number; code: number; body?: unknown }) {
    super(message);
    this.name = 'ZasdoorError';
    this.status = options.status;
    this.code = options.code;
    this.body = options.body;
    // Maintain the prototype chain when targeting ES5/ES2020 with downleveling.
    Object.setPrototypeOf(this, ZasdoorError.prototype);
  }
}

export interface ClientOptions {
  /** Server root, e.g. 'http://127.0.0.1:8000'. Trailing slashes are ignored. */
  baseUrl?: string;
  /** JWT sent as 'Authorization: Bearer <token>'. */
  token?: string;
  /** Custom fetch implementation (defaults to globalThis.fetch). */
  fetch?: typeof fetch;
  /** Extra headers applied to every request. */
  headers?: Record<string, string>;
  /** Request timeout in milliseconds (0 disables). Default: 30000. */
  timeoutMs?: number;
}

export interface RequestOptions {
  /** Query string values. undefined values are omitted. */
  query?: Record<string, string | number | boolean | undefined | null>;
  /** JSON request body (any JSON-serializable value). */
  body?: unknown;
  /** Form-urlencoded request body (used by OAuth endpoints). */
  form?: object;
  /** Override the bearer token for a single request; false omits it entirely. */
  token?: string | false;
  /** Extra headers for this request. */
  headers?: Record<string, string>;
  /** Override the request timeout in milliseconds. */
  timeoutMs?: number;
  /** Skip {code,msg,data} envelope unwrapping for raw endpoints. Default: false. */
  raw?: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Minimal fetch-based transport for the Zasdoor HTTP API.
 *
 * - Resolves relative paths against baseUrl.
 * - Sends Authorization: Bearer by default (public endpoints override with token:false).
 * - Unwraps the {code, msg, data} envelope and throws ZasdoorError when
 *   the HTTP status is not 2xx or the business code is non-zero.
 */
export class ZasdoorClient {
  readonly baseUrl: string;
  readonly options: ClientOptions;

  private token: string | undefined;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? 'http://127.0.0.1:8000').replace(/\/+$/, '');
    this.token = options.token;
    this.options = options;
    this.fetchImpl = options.fetch ?? globalThis.fetch;
    if (typeof this.fetchImpl !== 'function') {
      throw new Error('fetch is not available; supply ClientOptions.fetch');
    }
  }

  /** Replace the JWT used for subsequent requests. */
  setToken(token: string | undefined): void {
    this.token = token;
  }

  /** Current JWT, if any. */
  getToken(): string | undefined {
    return this.token;
  }

  /** Build a copy of this client with a different token, sharing configuration. */
  withToken(token: string | undefined): ZasdoorClient {
    return new ZasdoorClient({ ...this.options, baseUrl: this.baseUrl, token });
  }

  private url(path: string, query?: RequestOptions['query']): string {
    const absolute = /^https?:\/\//i.test(path)
      ? path
      : this.baseUrl + (path.startsWith('/') ? '' : '/') + path;
    const url = new URL(absolute);
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value === undefined || value === null) continue;
        url.searchParams.set(key, String(value));
      }
    }
    return url.toString();
  }

  /** Perform a request and return the unwrapped payload. */
  async request<T>(method: string, path: string, options: RequestOptions = {}): Promise<T> {
    const headers: Record<string, string> = { Accept: 'application/json', ...this.options.headers, ...options.headers };
    const bearer = options.token === false ? undefined : options.token ?? this.token;
    if (bearer) headers.Authorization = 'Bearer ' + bearer;

    let body: BodyInit | undefined;
    if (options.form !== undefined) {
      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(options.form) as [string, unknown][]) {
        if (value === undefined || value === null) continue;
        params.set(key, String(value));
      }
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      body = params.toString();
    } else if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(options.body);
    }

    const controller = new AbortController();
    const timeout = options.timeoutMs ?? this.options.timeoutMs ?? 30000;
    const timer = timeout > 0 ? setTimeout(() => controller.abort(), timeout) : undefined;
    let response: Response;
    try {
      response = await this.fetchImpl(this.url(path, options.query), {
        method,
        headers,
        body,
        signal: controller.signal,
      });
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') {
        throw new ZasdoorError('Request timed out after ' + timeout + 'ms: ' + method + ' ' + path, {
          status: 0,
          code: -1,
          body: error,
        });
      }
      throw error;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }

    const text = await response.text();
    let parsed: unknown = undefined;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }

    if (!response.ok) {
      let message = 'HTTP ' + response.status + ' ' + (response.statusText || method + ' ' + path);
      if (isRecord(parsed) && typeof parsed.msg === 'string') message = parsed.msg;
      else if (typeof parsed === 'string' && parsed) message = parsed;
      throw new ZasdoorError(message, {
        status: response.status,
        code: isRecord(parsed) && typeof parsed.code === 'number' ? parsed.code : response.status,
        body: parsed,
      });
    }

    if (options.raw) return parsed as T;

    if (isRecord(parsed) && 'code' in parsed && 'msg' in parsed && 'data' in parsed) {
      const envelope = parsed as unknown as Envelope<T>;
      if (envelope.code !== 0) {
        throw new ZasdoorError(envelope.msg || 'Zasdoor error ' + envelope.code, {
          status: response.status,
          code: envelope.code,
          body: parsed,
        });
      }
      return envelope.data;
    }

    // Raw endpoints (OAuth, metrics, file downloads) have no envelope.
    return parsed as T;
  }

  get<T>(path: string, options?: RequestOptions): Promise<T> {
    return this.request<T>('GET', path, options);
  }

  post<T>(path: string, options?: RequestOptions): Promise<T> {
    return this.request<T>('POST', path, options);
  }

  put<T>(path: string, options?: RequestOptions): Promise<T> {
    return this.request<T>('PUT', path, options);
  }

  patch<T>(path: string, options?: RequestOptions): Promise<T> {
    return this.request<T>('PATCH', path, options);
  }

  delete<T>(path: string, options?: RequestOptions): Promise<T> {
    return this.request<T>('DELETE', path, options);
  }
}

/** Convert a PageParams object into the wire query parameters. */
export function pageQuery(params: { page?: number; pageSize?: number } = {}): Record<string, number> {
  const query: Record<string, number> = {};
  if (params.page !== undefined) query.page = params.page;
  if (params.pageSize !== undefined) query.page_size = params.pageSize;
  return query;
}
