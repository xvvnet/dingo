export const TOKEN_KEY = "dingo.admin.token";

export class ApiError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
    this.name = "ApiError";
  }
}

export class AdminApi {
  constructor(
    private readonly token: () => string,
    private readonly onUnauthorized: () => void,
  ) {}

  async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const response = await fetch(`/admin/api${path}`, {
      method,
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      headers: {
        Accept: "application/json",
        "Accept-Language": navigator.language,
        Authorization: `Bearer ${this.token()}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });

    const text = await response.text();
    let data: unknown = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = {};
      }
    }
    if (response.status === 401) {
      this.onUnauthorized();
      throw new ApiError("Session expired", response.status);
    }
    if (!response.ok) {
      const message = typeof data === "object" && data && "error" in data && typeof data.error === "string"
        ? data.error
        : `Request failed (${response.status})`;
      throw new ApiError(message, response.status);
    }
    return data as T;
  }

  get<T>(path: string): Promise<T> {
    return this.request<T>("GET", path);
  }
}
