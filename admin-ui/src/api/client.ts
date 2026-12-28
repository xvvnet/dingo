import type { Language } from "../shared";

export const TOKEN_KEY = "dingo.admin.token";

export class ApiError extends Error {
  constructor(message: string, readonly status?: number, readonly data?: unknown, readonly retryAfter?: number) {
    super(message);
    this.name = "ApiError";
  }
}

// Each login owns its requests. Closing it also invalidates responses already being decoded.
export class AdminApi {
  private readonly session = new AbortController();

  constructor(
    private readonly token: string,
    private readonly lang: () => Language,
    private readonly onUnauthorized: () => void,
  ) {}

  close() {
    this.session.abort();
  }

  get<T>(path: string, signal?: AbortSignal): Promise<T> {
    return this.request<T>("GET", path, undefined, signal);
  }

  async request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
    const lifetime = this.session.signal;
    const pending = signal ? AbortSignal.any([lifetime, signal]) : lifetime;
    pending.throwIfAborted();
    const zh = this.lang() === "zh";
    let response: Response;
    let text: string;
    try {
      response = await fetch(`/admin/api${path}`, {
        method,
        signal: pending,
        cache: "no-store",
        credentials: "same-origin",
        redirect: "error",
        headers: {
          Accept: "application/json",
          "Accept-Language": zh ? "zh-CN" : "en",
          Authorization: `Bearer ${this.token}`,
          ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      text = await response.text();
    } catch {
      pending.throwIfAborted();
      throw new ApiError(zh ? "无法连接到服务器" : "Could not reach the server");
    }
    pending.throwIfAborted();
    const { status } = response;
    if (status === 401) {
      this.close();
      this.onUnauthorized();
      throw new ApiError(zh ? "管理令牌无效或已失效" : "Invalid or expired admin token", status);
    }

    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch {
      if (response.ok) throw new ApiError(zh ? "服务器响应格式错误" : "Invalid server response", status);
    }
    if (!response.ok) {
      const message = data && typeof data === "object" && "error" in data && typeof data.error === "string"
        ? data.error
        : "";
      const fallback = status === 404
        ? (zh ? "管理接口未启用" : "Admin API is not enabled")
        : (zh ? `请求失败（${status}）` : `Request failed (${status})`);
      const wait = Number(response.headers.get("Retry-After"));
      throw new ApiError(message || fallback, status, data, wait > 0 ? Math.ceil(wait) : undefined);
    }
    if (!data || typeof data !== "object") {
      throw new ApiError(zh ? "服务器响应格式错误" : "Invalid server response", status);
    }
    return data as T;
  }
}
