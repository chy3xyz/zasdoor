/**
 * System API — liveness/readiness probes, runtime info and dashboard counters.
 * Derived from docs/openapi.yaml (tags: Health & Metrics, System).
 */
import type { ZasdoorClient } from '../client.js';
import type { HealthStatus, SystemDashboard, SystemInfo } from '../types.js';

export class SystemApi {
  constructor(private readonly client: ZasdoorClient) {}

  /** GET /health/live — liveness probe (root-level, no /api/v1 prefix). */
  live(): Promise<HealthStatus> {
    return this.client.get('/health/live', { token: false });
  }

  /** GET /api/v1/health/live — liveness probe under the admin prefix. */
  liveV1(): Promise<HealthStatus> {
    return this.client.get('/api/v1/health/live', { token: false });
  }

  /** GET /api/v1/health/ready — readiness probe. */
  ready(): Promise<HealthStatus> {
    return this.client.get('/api/v1/health/ready', { token: false });
  }

  /** GET /api/v1/system/info — admin-only runtime diagnostics. */
  info(): Promise<SystemInfo> {
    return this.client.get('/api/v1/system/info');
  }

  /** GET /api/v1/system/dashboard — admin-only dashboard counters. */
  dashboard(): Promise<SystemDashboard> {
    return this.client.get('/api/v1/system/dashboard');
  }
}
