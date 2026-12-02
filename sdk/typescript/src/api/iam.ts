/**
 * IAM API — organizations, projects, applications, roles and authorization.
 * Derived from docs/openapi.yaml (tag: IAM / Authorization).
 */
import { pageQuery, type ZasdoorClient } from '../client.js';
import type {
  Application,
  AssignRoleRequest,
  AuthzCheckRequest,
  AuthzCheckResult,
  CreateApplicationRequest,
  CreateOrganizationRequest,
  CreateProjectRequest,
  CreateRoleRequest,
  IdRecord,
  IamSession,
  Organization,
  PageParams,
  PagedData,
  Project,
  Role,
} from '../types.js';

const IAM = '/api/v1/iam';

export class IamApi {
  constructor(private readonly client: ZasdoorClient) {}

  /* --------------------------------------------------- organizations */

  listOrganizations(params?: PageParams): Promise<PagedData<Organization>> {
    return this.client.get(IAM + '/organizations', { query: pageQuery(params) });
  }

  createOrganization(body: CreateOrganizationRequest): Promise<IdRecord> {
    return this.client.post(IAM + '/organizations', { body });
  }

  getOrganization(id: number): Promise<Organization> {
    return this.client.get(IAM + '/organizations/' + encodeURIComponent(String(id)));
  }

  deleteOrganization(id: number): Promise<null> {
    return this.client.delete(IAM + '/organizations/' + encodeURIComponent(String(id)));
  }

  /* -------------------------------------------------------- projects */

  listProjects(params?: PageParams): Promise<PagedData<Project>> {
    return this.client.get(IAM + '/projects', { query: pageQuery(params) });
  }

  createProject(body: CreateProjectRequest): Promise<IdRecord> {
    return this.client.post(IAM + '/projects', { body });
  }

  getProject(id: number): Promise<Project> {
    return this.client.get(IAM + '/projects/' + encodeURIComponent(String(id)));
  }

  deleteProject(id: number): Promise<null> {
    return this.client.delete(IAM + '/projects/' + encodeURIComponent(String(id)));
  }

  /* ---------------------------------------------------- applications */

  listApplications(projectId: number, params?: PageParams): Promise<PagedData<Application>> {
    return this.client.get(IAM + '/projects/' + encodeURIComponent(String(projectId)) + '/applications', {
      query: pageQuery(params),
    });
  }

  createApplication(projectId: number, body: CreateApplicationRequest): Promise<IdRecord> {
    return this.client.post(IAM + '/projects/' + encodeURIComponent(String(projectId)) + '/applications', { body });
  }

  deleteApplication(id: number): Promise<null> {
    return this.client.delete(IAM + '/applications/' + encodeURIComponent(String(id)));
  }

  /* ----------------------------------------------------------- roles */

  listRoles(projectId: number, params?: PageParams): Promise<PagedData<Role>> {
    return this.client.get(IAM + '/projects/' + encodeURIComponent(String(projectId)) + '/roles', {
      query: pageQuery(params),
    });
  }

  createRole(projectId: number, body: CreateRoleRequest): Promise<IdRecord> {
    return this.client.post(IAM + '/projects/' + encodeURIComponent(String(projectId)) + '/roles', { body });
  }

  deleteRole(id: number): Promise<null> {
    return this.client.delete(IAM + '/roles/' + encodeURIComponent(String(id)));
  }

  assignRole(roleId: number, body: AssignRoleRequest): Promise<null> {
    return this.client.post(IAM + '/roles/' + encodeURIComponent(String(roleId)) + '/assign', { body });
  }

  /* -------------------------------------------------------- sessions */

  listUserSessions(userId: number): Promise<PagedData<IamSession>> {
    return this.client.get(IAM + '/users/' + encodeURIComponent(String(userId)) + '/sessions');
  }

  revokeSession(sessionId: number): Promise<null> {
    return this.client.post(IAM + '/sessions/' + encodeURIComponent(String(sessionId)) + '/revoke');
  }

  revokeUserSessions(userId: number): Promise<null> {
    return this.client.post(IAM + '/users/' + encodeURIComponent(String(userId)) + '/revoke-sessions');
  }

  /* --------------------------------------------------- authorization */

  checkAuthorization(body: AuthzCheckRequest): Promise<AuthzCheckResult> {
    return this.client.post(IAM + '/authz/check', { body });
  }
}
