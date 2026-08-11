package middleware

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/constant"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/logger"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/relaykit/types"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/service/authz"
	"github.com/QuantumNous/new-api/setting/ratio_setting"

	"github.com/bytedance/gopkg/util/gopool"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const (
	authIdentityContextKey       = "auth_identity"
	dashboardPrincipalContextKey = "dashboard_principal"
)

// DashboardPrincipal separates authentication provenance from NewAPI's legacy
// local role. Managed principals are authorized only by Access Governance.
type DashboardPrincipal struct {
	UserID        int
	Subject       string
	Managed       bool
	SessionID     string
	LoginMethod   string
	CredentialPAT bool
}

type dashboardCredentialKind int

const (
	dashboardCredentialUnmatched dashboardCredentialKind = iota
	dashboardCredentialInternal
	dashboardCredentialPAT
)

type dashboardAuthentication struct {
	user      *model.UserBase
	identity  service.AuthIdentity
	kind      dashboardCredentialKind
	principal DashboardPrincipal
}

var errLifecycleStoreUnavailable = errors.New("durable lifecycle state is unavailable")

func validUserInfo(username string, role int) bool {
	// check username is empty
	if strings.TrimSpace(username) == "" {
		return false
	}
	if !common.IsValidateRole(role) {
		return false
	}
	return true
}

func authHelper(c *gin.Context, minRole int) {
	authentication, err := authenticateDashboardRequest(c)
	if err != nil {
		writeDashboardAuthError(c, err)
		return
	}
	user := authentication.user
	if user.Status != common.UserStatusEnabled {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "code": "AUTH_USER_DISABLED", "message": common.TranslateMessage(c, i18n.MsgAuthUserBanned)})
		return
	}
	if !validUserInfo(user.Username, user.Role) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "code": "AUTH_USER_INVALID", "message": common.TranslateMessage(c, i18n.MsgAuthUserInfoInvalid)})
		return
	}
	if authentication.principal.Managed {
		if minRole >= common.RoleAdminUser {
			abortEnterpriseAuthorizationUnavailable(c, "AUTHZ_POLICY_UNMAPPED")
			return
		}
	} else if user.Role < minRole {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"success": false, "code": "AUTH_INSUFFICIENT_PRIVILEGE", "message": common.TranslateMessage(c, i18n.MsgAuthInsufficientPrivilege)})
		return
	}
	setDashboardAuthContext(c, authentication)

	// 管理/root 写操作审计兜底：内聚在鉴权链路里，保证任何经过 AdminAuth/RootAuth
	// 的写接口都会自动留痕（无需在路由上单独挂审计中间件，避免漏挂）。
	// handler 内手动埋点者会设置 ContextKeyAuditLogged，finishAdminAudit 据此跳过。
	var auditWriter *auditResponseWriter
	if minRole >= common.RoleAdminUser {
		auditWriter = beginAdminAudit(c)
	}

	c.Next()

	finishAdminAudit(c, auditWriter)
}

func TryUserAuth() func(c *gin.Context) {
	return func(c *gin.Context) {
		authentication, err := classifyDashboardCredential(c)
		if err != nil {
			writeDashboardAuthError(c, err)
			return
		}
		if authentication.kind != dashboardCredentialUnmatched {
			setDashboardAuthContext(c, authentication)
		}
		c.Next()
	}
}

func UserAuth() func(c *gin.Context) {
	return func(c *gin.Context) {
		authHelper(c, common.RoleCommonUser)
	}
}

func AdminAuth() func(c *gin.Context) {
	return func(c *gin.Context) {
		authHelper(c, common.RoleAdminUser)
	}
}

func RootAuth() func(c *gin.Context) {
	return func(c *gin.Context) {
		authHelper(c, common.RoleRootUser)
	}
}

// GetAuthIdentity returns a dashboard session identity. PAT-authenticated
// requests intentionally have no SessionID and cannot manage browser sessions.
func GetAuthIdentity(c *gin.Context) (service.AuthIdentity, bool) {
	value, ok := c.Get(authIdentityContextKey)
	if !ok {
		return service.AuthIdentity{}, false
	}
	identity, ok := value.(service.AuthIdentity)
	return identity, ok
}

func GetDashboardPrincipal(c *gin.Context) (DashboardPrincipal, bool) {
	value, ok := c.Get(dashboardPrincipalContextKey)
	if !ok {
		return DashboardPrincipal{}, false
	}
	principal, ok := value.(DashboardPrincipal)
	if !ok || principal.UserID <= 0 {
		return DashboardPrincipal{}, false
	}
	return principal, true
}

// GetSessionAuthIdentity returns only identities backed by a live dashboard
// session. PAT-authenticated requests intentionally fail this check.
func GetSessionAuthIdentity(c *gin.Context) (service.AuthIdentity, bool) {
	identity, ok := GetAuthIdentity(c)
	if !ok {
		identity = service.AuthIdentity{
			UserID:          c.GetInt("id"),
			SessionID:       c.GetString("session_id"),
			UserAuthVersion: c.GetInt64("auth_version"),
			SessionVersion:  c.GetInt64("session_version"),
		}
	}
	if identity.UserID <= 0 || identity.SessionID == "" || identity.UserAuthVersion <= 0 || identity.SessionVersion <= 0 {
		return service.AuthIdentity{}, false
	}
	return identity, true
}

func authenticateDashboardRequest(c *gin.Context) (dashboardAuthentication, error) {
	authentication, err := classifyDashboardCredential(c)
	if err != nil {
		return dashboardAuthentication{}, err
	}
	if authentication.kind == dashboardCredentialUnmatched {
		return dashboardAuthentication{}, service.ErrAuthTokenInvalid
	}
	return authentication, nil
}

func classifyDashboardCredential(c *gin.Context) (dashboardAuthentication, error) {
	if common.SSOOnlyMode {
		return classifySluiceDashboardCredential(c)
	}
	raw, ok := authorizationToken(c.GetHeader("Authorization"))
	if !ok {
		return dashboardAuthentication{kind: dashboardCredentialUnmatched}, nil
	}
	identity, internal, err := service.ParseDashboardAccessToken(raw)
	if internal {
		if err != nil {
			return dashboardAuthentication{kind: dashboardCredentialInternal}, err
		}
		session, user, err := service.ValidateLoginSession(identity)
		if err != nil {
			return dashboardAuthentication{kind: dashboardCredentialInternal}, err
		}
		return bindDashboardSessionAuthority(c, identity, session, user, false)
	}
	patUser, err := model.ValidateAccessToken(raw)
	if err != nil {
		return dashboardAuthentication{kind: dashboardCredentialPAT}, err
	}
	if patUser == nil || patUser.Id <= 0 {
		return dashboardAuthentication{kind: dashboardCredentialUnmatched}, nil
	}
	user, err := model.GetUserCache(patUser.Id)
	if err != nil {
		return dashboardAuthentication{kind: dashboardCredentialPAT}, err
	}
	managed, active, _, err := model.CheckSluiceUserLifecycle(user.Id)
	if err != nil {
		return dashboardAuthentication{kind: dashboardCredentialPAT}, fmt.Errorf("%w: %v", errLifecycleStoreUnavailable, err)
	}
	if managed {
		if !active {
			return dashboardAuthentication{kind: dashboardCredentialPAT}, model.ErrSluiceLifecycleInactive
		}
		// A managed browser identity must present a server-side Session plus
		// current Sluice identity; a legacy PAT must never recover local-role
		// authority when SSO_ONLY is temporarily disabled.
		return dashboardAuthentication{kind: dashboardCredentialPAT}, service.ErrAuthTokenInvalid
	}
	identity = service.AuthIdentity{UserID: user.Id, UserAuthVersion: user.AuthVersion}
	return dashboardAuthentication{
		user:     user,
		identity: identity,
		kind:     dashboardCredentialPAT,
		principal: DashboardPrincipal{
			UserID:        user.Id,
			CredentialPAT: true,
		},
	}, nil
}

func classifySluiceDashboardCredential(c *gin.Context) (dashboardAuthentication, error) {
	raw, ok := authorizationToken(c.GetHeader("Authorization"))
	if !ok {
		return dashboardAuthentication{kind: dashboardCredentialUnmatched}, nil
	}
	identity, internal, err := service.ParseDashboardAccessToken(raw)
	if !internal || err != nil {
		return dashboardAuthentication{kind: dashboardCredentialInternal}, service.ErrAuthTokenInvalid
	}
	session, sessionUser, err := service.ValidateLoginSession(identity)
	if err != nil {
		return dashboardAuthentication{kind: dashboardCredentialInternal}, err
	}
	return bindDashboardSessionAuthority(c, identity, session, sessionUser, true)
}

func bindDashboardSessionAuthority(c *gin.Context, identity service.AuthIdentity, session *model.UserSession, sessionUser *model.UserBase, requireSluiceLogin bool) (dashboardAuthentication, error) {
	if session == nil || sessionUser == nil {
		return dashboardAuthentication{kind: dashboardCredentialInternal}, service.ErrAuthTokenInvalid
	}
	managed, active, _, err := model.CheckSluiceUserLifecycle(identity.UserID)
	if err != nil {
		return dashboardAuthentication{kind: dashboardCredentialInternal}, fmt.Errorf("%w: %v", errLifecycleStoreUnavailable, err)
	}
	if requireSluiceLogin && session.LoginMethod != "sso:sluice" {
		return dashboardAuthentication{kind: dashboardCredentialInternal}, service.ErrAuthTokenInvalid
	}
	if managed {
		if !active {
			return dashboardAuthentication{kind: dashboardCredentialInternal}, model.ErrSluiceLifecycleInactive
		}
		return bindSluiceDashboardSession(c, identity, session, sessionUser)
	}
	if requireSluiceLogin || session.LoginMethod == "sso:sluice" {
		return dashboardAuthentication{kind: dashboardCredentialInternal}, service.ErrAuthTokenInvalid
	}
	return dashboardAuthentication{
		user:     sessionUser,
		identity: identity,
		kind:     dashboardCredentialInternal,
		principal: DashboardPrincipal{
			UserID:      sessionUser.Id,
			SessionID:   identity.SessionID,
			LoginMethod: session.LoginMethod,
		},
	}, nil
}

func bindSluiceDashboardSession(c *gin.Context, identity service.AuthIdentity, session *model.UserSession, sessionUser *model.UserBase) (dashboardAuthentication, error) {
	if session == nil || sessionUser == nil {
		return dashboardAuthentication{kind: dashboardCredentialInternal}, service.ErrAuthTokenInvalid
	}
	gatewayIdentity, err := resolveSluiceIdentity(c)
	if err != nil {
		if !errors.Is(err, common.ErrGatewayMFAKey) && !errors.Is(err, common.ErrGatewayMFAInvalid) {
			return dashboardAuthentication{kind: dashboardCredentialInternal}, service.ErrAuthTokenInvalid
		}
		return dashboardAuthentication{kind: dashboardCredentialInternal}, err
	}
	sluiceUser, _, err := model.ResolveOrCreateSluiceUser(gatewayIdentity)
	if err != nil {
		if errors.Is(err, model.ErrSluiceLifecycleInactive) {
			return dashboardAuthentication{kind: dashboardCredentialInternal}, err
		}
		return dashboardAuthentication{kind: dashboardCredentialInternal}, fmt.Errorf("%w: %v", errLifecycleStoreUnavailable, err)
	}
	if sluiceUser.Id != identity.UserID || sessionUser.Id != identity.UserID {
		return dashboardAuthentication{kind: dashboardCredentialInternal}, service.ErrAuthTokenInvalid
	}
	user, err := model.GetUserCache(identity.UserID)
	if err != nil {
		return dashboardAuthentication{kind: dashboardCredentialInternal}, err
	}
	subject, err := service.CanonicalEnterpriseSubject(gatewayIdentity.Subject)
	if err != nil {
		return dashboardAuthentication{kind: dashboardCredentialInternal}, service.ErrAuthTokenInvalid
	}
	return dashboardAuthentication{
		user:     user,
		identity: identity,
		kind:     dashboardCredentialInternal,
		principal: DashboardPrincipal{
			UserID:      user.Id,
			Subject:     subject,
			Managed:     true,
			SessionID:   identity.SessionID,
			LoginMethod: session.LoginMethod,
		},
	}, nil
}

func authorizationToken(header string) (string, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return "", false
	}
	parts := strings.Fields(header)
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		header = parts[1]
	} else if len(parts) != 1 {
		return "", false
	}
	return header, header != ""
}

func setDashboardAuthContext(c *gin.Context, authentication dashboardAuthentication) {
	user := authentication.user
	identity := authentication.identity
	c.Header("Auth-Version", "864b7076dbcd0a3c01b5520316720ebf")
	c.Set("username", user.Username)
	c.Set("role", user.Role)
	c.Set("id", user.Id)
	c.Set("group", user.Group)
	c.Set("user_group", user.Group)
	c.Set("use_access_token", authentication.kind == dashboardCredentialPAT)
	c.Set("session_id", identity.SessionID)
	c.Set("auth_version", identity.UserAuthVersion)
	c.Set("session_version", identity.SessionVersion)
	c.Set(authIdentityContextKey, identity)
	c.Set(dashboardPrincipalContextKey, authentication.principal)
	user.WriteContext(c)
}

func writeDashboardAuthError(c *gin.Context, err error) {
	if errors.Is(err, common.ErrGatewayMFAKey) || errors.Is(err, common.ErrGatewayMFAInvalid) {
		writeSluiceIdentityError(c, err)
		return
	}
	if errors.Is(err, service.ErrAuthTokenExpired) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "code": "AUTH_TOKEN_EXPIRED", "message": common.TranslateMessage(c, i18n.MsgAuthNotLoggedIn)})
		return
	}
	if errors.Is(err, service.ErrLoginSessionRevoked) || errors.Is(err, gorm.ErrRecordNotFound) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "code": "AUTH_SESSION_REVOKED", "message": common.TranslateMessage(c, i18n.MsgAuthNotLoggedIn)})
		return
	}
	if errors.Is(err, service.ErrAuthTokenInvalid) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "code": "AUTH_UNAUTHORIZED", "message": common.TranslateMessage(c, i18n.MsgAuthAccessTokenInvalid)})
		return
	}
	if errors.Is(err, model.ErrSluiceLifecycleInactive) {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"success": false, "code": "AUTH_LIFECYCLE_INACTIVE", "message": common.TranslateMessage(c, i18n.MsgAuthUserBanned)})
		return
	}
	if errors.Is(err, errLifecycleStoreUnavailable) {
		common.SysLog("dashboard lifecycle state error: " + err.Error())
		c.Header("Retry-After", "1")
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"success": false, "code": "AUTH_STATE_UNAVAILABLE", "message": http.StatusText(http.StatusServiceUnavailable)})
		return
	}
	common.SysLog("dashboard authentication error: " + err.Error())
	c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"success": false, "code": "AUTH_INTERNAL_ERROR", "message": common.TranslateMessage(c, i18n.MsgDatabaseError)})
}

func RequirePermission(permission authz.Permission) func(c *gin.Context) {
	return func(c *gin.Context) {
		if principal, ok := GetDashboardPrincipal(c); ok && principal.Managed {
			abortEnterpriseAuthorizationUnavailable(c, "AUTHZ_POLICY_UNMAPPED")
			return
		}
		role := c.GetInt("role")
		userID := c.GetInt("id")
		if authz.Can(userID, role, permission) {
			c.Next()
			return
		}
		c.JSON(http.StatusForbidden, gin.H{
			"success": false,
			"message": common.TranslateMessage(c, i18n.MsgAuthInsufficientPrivilege),
		})
		c.Abort()
	}
}

// RoutePolicy is the complete policy contract for one protected endpoint. A
// missing field is a deployment error and fails closed for every principal.
type RoutePolicy struct {
	Permission string
	Risk       service.EnterpriseRisk
	Resource   func(*gin.Context) (service.EnterpriseResource, error)
	Legacy     func(*gin.Context) bool
	Audit      bool
}

var enterprisePermissionChecker = service.CheckEnterprisePermission

// RequireEnterprisePermission is the strong PEP for migrated endpoints.
// Managed principals never consult local role numbers or Casbin. Unmanaged
// callers use only the route's explicit legacy callback.
func RequireEnterprisePermission(policy RoutePolicy) gin.HandlerFunc {
	return func(c *gin.Context) {
		principal, ok := GetDashboardPrincipal(c)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"success": false,
				"code":    "AUTH_UNAUTHORIZED",
				"message": common.TranslateMessage(c, i18n.MsgAuthNotLoggedIn),
			})
			return
		}
		if !service.IsValidEnterprisePermission(policy.Permission) || !service.IsValidEnterpriseRisk(policy.Risk) || policy.Resource == nil {
			if principal.Managed && policy.Audit {
				recordEnterpriseAuthorizationDecision(c, principal, policy, service.EnterpriseResource{}, "indeterminate", http.StatusServiceUnavailable)
			}
			abortEnterpriseAuthorizationUnavailable(c, "AUTHZ_POLICY_UNMAPPED")
			return
		}
		resource, err := policy.Resource(c)
		if err != nil || !service.IsValidEnterpriseResource(resource) {
			if principal.Managed && policy.Audit {
				recordEnterpriseAuthorizationDecision(c, principal, policy, resource, "indeterminate", http.StatusServiceUnavailable)
			}
			abortEnterpriseAuthorizationUnavailable(c, "AUTHZ_POLICY_INVALID")
			return
		}
		if !principal.Managed {
			if policy.Legacy == nil {
				abortEnterpriseAuthorizationUnavailable(c, "AUTHZ_LEGACY_UNMAPPED")
				return
			}
			if !policy.Legacy(c) {
				abortEnterpriseAuthorizationDenied(c)
				return
			}
			continueEnterpriseAuthorizedRoute(c, policy.Audit)
			return
		}

		result, err := enterprisePermissionChecker(c.Request.Context(), service.EnterpriseAuthorizationRequest{
			Subject:    principal.Subject,
			Permission: policy.Permission,
			Resource:   resource,
			Risk:       policy.Risk,
			Context: service.EnterpriseConditionContext{
				MFA:       trustedMFAForEnterpriseDecision(c),
				RequestID: c.GetString(common.RequestIdKey),
			},
		})
		if err != nil {
			if policy.Audit {
				recordEnterpriseAuthorizationDecision(c, principal, policy, resource, "indeterminate", http.StatusServiceUnavailable)
			}
			abortEnterpriseAuthorizationUnavailable(c, "AUTHZ_INDETERMINATE")
			return
		}
		if result.Decision != service.EnterpriseDecisionAllow {
			if policy.Audit {
				recordEnterpriseAuthorizationDecision(c, principal, policy, resource, "deny", http.StatusForbidden)
			}
			abortEnterpriseAuthorizationDenied(c)
			return
		}
		c.Set("enterprise_permission", policy.Permission)
		c.Set("enterprise_policy_epoch", result.PolicyEpoch)
		c.Set("enterprise_resource_type", resource.Type)
		c.Set("enterprise_resource_id", resource.ID)
		if policy.Audit {
			recordEnterpriseAuthorizationDecision(c, principal, policy, resource, "allow", http.StatusOK)
		}
		continueEnterpriseAuthorizedRoute(c, policy.Audit)
	}
}

func trustedMFAForEnterpriseDecision(c *gin.Context) bool {
	if !common.TrustedMFAEnabled {
		return false
	}
	identity, identityOK := GetSluiceIdentity(c)
	assertion, assertionOK := GetSluiceMFAAssertion(c)
	return identityOK && assertionOK && assertion.IsStrongAt(identity.Subject, time.Now())
}

func IsManagedDashboardRequest(c *gin.Context) bool {
	principal, ok := GetDashboardPrincipal(c)
	return ok && principal.Managed
}

func HasManagedEnterpriseAuthorization(c *gin.Context) bool {
	if !IsManagedDashboardRequest(c) || !service.IsValidEnterprisePermission(c.GetString("enterprise_permission")) {
		return false
	}
	return service.IsValidEnterpriseResource(service.EnterpriseResource{
		Type: c.GetString("enterprise_resource_type"),
		ID:   c.GetString("enterprise_resource_id"),
	})
}

func HasManagedEnterprisePermission(c *gin.Context, permission string) bool {
	return HasManagedEnterpriseAuthorization(c) && c.GetString("enterprise_permission") == permission
}

func continueEnterpriseAuthorizedRoute(c *gin.Context, audit bool) {
	var writer *auditResponseWriter
	if audit {
		writer = beginAdminAudit(c)
	}
	c.Next()
	finishAdminAudit(c, writer)
}

type enterpriseAuthorizationAuditEvent struct {
	UserID        int
	Actor         string
	Username      string
	AuthMethod    string
	Permission    string
	Resource      service.EnterpriseResource
	Decision      string
	CorrelationID string
	Method        string
	Route         string
	IP            string
	Status        int
}

var enterpriseAuthorizationAuditRecorder = func(event enterpriseAuthorizationAuditEvent) {
	content := "enterprise authorization " + event.Decision
	opParams := map[string]interface{}{
		"permission":     event.Permission,
		"resource_type":  event.Resource.Type,
		"resource_id":    event.Resource.ID,
		"decision":       event.Decision,
		"correlation_id": event.CorrelationID,
	}
	adminInfo := map[string]interface{}{
		"actor":          event.Actor,
		"admin_id":       event.UserID,
		"admin_username": event.Username,
		"auth_method":    event.AuthMethod,
	}
	auditInfo := map[string]interface{}{
		"method":         event.Method,
		"route":          event.Route,
		"status":         event.Status,
		"permission":     event.Permission,
		"resource_type":  event.Resource.Type,
		"resource_id":    event.Resource.ID,
		"decision":       event.Decision,
		"correlation_id": event.CorrelationID,
	}
	gopool.Go(func() {
		model.RecordOperationAuditLog(event.UserID, content, event.IP, "enterprise.authorization", opParams, adminInfo, auditInfo)
	})
}

func recordEnterpriseAuthorizationDecision(c *gin.Context, principal DashboardPrincipal, policy RoutePolicy, resource service.EnterpriseResource, decision string, status int) {
	actor := principal.Subject
	if actor == "" {
		actor = "legacy-user:" + strconv.Itoa(principal.UserID)
	}
	enterpriseAuthorizationAuditRecorder(enterpriseAuthorizationAuditEvent{
		UserID: principal.UserID, Actor: actor, Username: c.GetString("username"),
		AuthMethod: principal.LoginMethod, Permission: policy.Permission,
		Resource: resource, Decision: decision, CorrelationID: c.GetString(common.RequestIdKey),
		Method: c.Request.Method, Route: c.FullPath(), IP: c.ClientIP(), Status: status,
	})
}

func abortEnterpriseAuthorizationDenied(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"success": false,
		"code":    "AUTHZ_DENIED",
		"message": common.TranslateMessage(c, i18n.MsgAuthInsufficientPrivilege),
	})
}

func abortEnterpriseAuthorizationUnavailable(c *gin.Context, code string) {
	c.Header("Cache-Control", "no-store")
	c.Header("Retry-After", "1")
	c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{
		"success": false,
		"code":    code,
		"message": http.StatusText(http.StatusServiceUnavailable),
	})
}

func WssAuth(c *gin.Context) {

}

// TokenOrUserAuth allows either session-based user auth or API token auth.
// Used for endpoints that need to be accessible from both the dashboard and API clients.
func TokenOrUserAuth() func(c *gin.Context) {
	return func(c *gin.Context) {
		raw, ok := authorizationToken(c.GetHeader("Authorization"))
		if ok {
			identity, internal, err := service.ParseDashboardAccessToken(raw)
			if !internal {
				TokenAuth()(c)
				return
			}
			if err != nil {
				writeDashboardAuthError(c, err)
				return
			}
			session, user, err := service.ValidateLoginSession(identity)
			if err != nil {
				writeDashboardAuthError(c, err)
				return
			}
			authentication, err := bindDashboardSessionAuthority(c, identity, session, user, common.SSOOnlyMode)
			if err != nil {
				writeDashboardAuthError(c, err)
				return
			}
			setDashboardAuthContext(c, authentication)
			c.Next()
			return
		}
		// Opaque credentials are relay API keys here, never dashboard PATs.
		TokenAuth()(c)
	}
}

// TokenAuthReadOnly 宽松版本的令牌认证中间件，用于只读查询接口。
// 只验证令牌 key 是否存在，不检查令牌状态、过期时间和额度。
// 即使令牌已过期、已耗尽或已禁用，也允许访问。
// 仍然检查用户是否被封禁。
func TokenAuthReadOnly() func(c *gin.Context) {
	return func(c *gin.Context) {
		rawKey := c.Request.Header.Get("Authorization")
		if rawKey == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"success": false,
				"message": common.TranslateMessage(c, i18n.MsgTokenNotProvided),
			})
			c.Abort()
			return
		}
		if strings.HasPrefix(rawKey, "Bearer ") || strings.HasPrefix(rawKey, "bearer ") {
			rawKey = strings.TrimSpace(rawKey[7:])
		}

		token, _, err := resolvePresentedTokenWithLifecycle(rawKey)
		if err != nil {
			if errors.Is(err, model.ErrSluiceLifecycleInactive) {
				c.JSON(http.StatusForbidden, gin.H{
					"success": false,
					"code":    "AUTH_LIFECYCLE_INACTIVE",
					"message": common.TranslateMessage(c, i18n.MsgAuthUserBanned),
				})
			} else if errors.Is(err, errLifecycleStoreUnavailable) {
				c.Header("Retry-After", "1")
				c.JSON(http.StatusServiceUnavailable, gin.H{
					"success": false,
					"code":    "AUTH_STATE_UNAVAILABLE",
					"message": http.StatusText(http.StatusServiceUnavailable),
				})
			} else if errors.Is(err, gorm.ErrRecordNotFound) {
				c.JSON(http.StatusUnauthorized, gin.H{
					"success": false,
					"message": common.TranslateMessage(c, i18n.MsgTokenInvalid),
				})
			} else {
				common.SysLog("TokenAuthReadOnly GetTokenByKey database error: " + err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{
					"success": false,
					"message": common.TranslateMessage(c, i18n.MsgDatabaseError),
				})
			}
			c.Abort()
			return
		}

		// TokenAuthReadOnly must keep allowing other token states to query read-only
		// data, such as token usage logs; only explicitly disabled tokens are denied.
		if token.Status == common.TokenStatusDisabled {
			c.JSON(http.StatusUnauthorized, gin.H{
				"success": false,
				"message": common.TranslateMessage(c, i18n.MsgTokenStatusUnavailable),
			})
			c.Abort()
			return
		}

		userCache, err := model.GetUserCache(token.UserId)
		if err != nil {
			common.SysLog(fmt.Sprintf("TokenAuthReadOnly GetUserCache error for user %d: %v", token.UserId, err))
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": common.TranslateMessage(c, i18n.MsgDatabaseError),
			})
			c.Abort()
			return
		}
		if userCache.Status != common.UserStatusEnabled {
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"message": common.TranslateMessage(c, i18n.MsgAuthUserBanned),
			})
			c.Abort()
			return
		}

		c.Set("id", token.UserId)
		c.Set("token_id", token.Id)
		c.Set("token_key", token.Key)
		c.Next()
	}
}

func TokenAuth() func(c *gin.Context) {
	return func(c *gin.Context) {
		// 先检测是否为ws
		if c.Request.Header.Get("Sec-WebSocket-Protocol") != "" {
			// Sec-WebSocket-Protocol: realtime, openai-insecure-api-key.sk-xxx, openai-beta.realtime-v1
			// read sk from Sec-WebSocket-Protocol
			key := c.Request.Header.Get("Sec-WebSocket-Protocol")
			parts := strings.Split(key, ",")
			for _, part := range parts {
				part = strings.TrimSpace(part)
				if strings.HasPrefix(part, "openai-insecure-api-key") {
					key = strings.TrimPrefix(part, "openai-insecure-api-key.")
					break
				}
			}
			c.Request.Header.Set("Authorization", "Bearer "+key)
		}
		// 检查path包含/v1/messages 或 /v1/models
		if strings.Contains(c.Request.URL.Path, "/v1/messages") || strings.Contains(c.Request.URL.Path, "/v1/models") {
			anthropicKey := c.Request.Header.Get("x-api-key")
			if anthropicKey != "" {
				c.Request.Header.Set("Authorization", "Bearer "+anthropicKey)
			}
		}
		// gemini api 从query中获取key
		if strings.HasPrefix(c.Request.URL.Path, "/v1beta/models") ||
			strings.HasPrefix(c.Request.URL.Path, "/v1beta/openai/models") ||
			strings.HasPrefix(c.Request.URL.Path, "/v1/models/") {
			skKey := c.Query("key")
			if skKey != "" {
				c.Request.Header.Set("Authorization", "Bearer "+skKey)
			}
			// 从x-goog-api-key header中获取key
			xGoogKey := c.Request.Header.Get("x-goog-api-key")
			if xGoogKey != "" {
				c.Request.Header.Set("Authorization", "Bearer "+xGoogKey)
			}
		}
		rawKey := c.Request.Header.Get("Authorization")
		if strings.HasPrefix(rawKey, "Bearer ") || strings.HasPrefix(rawKey, "bearer ") {
			rawKey = strings.TrimSpace(rawKey[7:])
		}
		if rawKey == "" || rawKey == "midjourney-proxy" {
			rawKey = c.Request.Header.Get("mj-api-secret")
			if strings.HasPrefix(rawKey, "Bearer ") || strings.HasPrefix(rawKey, "bearer ") {
				rawKey = strings.TrimSpace(rawKey[7:])
			}
		}
		token, parts, err := resolvePresentedTokenWithLifecycle(rawKey)
		if err == nil {
			token, err = model.ValidateResolvedUserToken(token)
		} else if errors.Is(err, model.ErrSluiceLifecycleInactive) || errors.Is(err, errLifecycleStoreUnavailable) {
			// Preserve lifecycle classification for fail-closed status mapping.
		} else if errors.Is(err, gorm.ErrRecordNotFound) {
			err = model.ErrTokenInvalid
		} else {
			err = fmt.Errorf("%w: %v", model.ErrDatabase, err)
		}
		if token != nil {
			id := c.GetInt("id")
			if id == 0 {
				c.Set("id", token.UserId)
			}
		}
		if err != nil {
			if errors.Is(err, model.ErrSluiceLifecycleInactive) {
				abortWithOpenAiMessage(c, http.StatusForbidden,
					common.TranslateMessage(c, i18n.MsgAuthUserBanned), types.ErrorCodeAccessDenied)
			} else if errors.Is(err, errLifecycleStoreUnavailable) {
				c.Header("Retry-After", "1")
				abortWithOpenAiMessage(c, http.StatusServiceUnavailable, http.StatusText(http.StatusServiceUnavailable))
			} else if errors.Is(err, model.ErrDatabase) {
				common.SysLog("TokenAuth ValidateUserToken database error: " + err.Error())
				abortWithOpenAiMessage(c, http.StatusInternalServerError,
					common.TranslateMessage(c, i18n.MsgDatabaseError))
			} else {
				abortWithOpenAiMessage(c, http.StatusUnauthorized,
					common.TranslateMessage(c, i18n.MsgTokenInvalid))
			}
			return
		}

		allowIps := token.GetIpLimits()
		if len(allowIps) > 0 {
			clientIp := c.ClientIP()
			logger.LogDebug(c, "Token has IP restrictions, checking client IP %s", clientIp)
			ip := net.ParseIP(clientIp)
			if ip == nil {
				abortWithOpenAiMessage(c, http.StatusForbidden, "无法解析客户端 IP 地址")
				return
			}
			if common.IsIpInCIDRList(ip, allowIps) == false {
				abortWithOpenAiMessage(c, http.StatusForbidden, "您的 IP 不在令牌允许访问的列表中", types.ErrorCodeAccessDenied)
				return
			}
			logger.LogDebug(c, "Client IP %s passed the token IP restrictions check", clientIp)
		}

		userCache, err := model.GetUserCache(token.UserId)
		if err != nil {
			common.SysLog(fmt.Sprintf("TokenAuth GetUserCache error for user %d: %v", token.UserId, err))
			abortWithOpenAiMessage(c, http.StatusInternalServerError,
				common.TranslateMessage(c, i18n.MsgDatabaseError))
			return
		}
		userEnabled := userCache.Status == common.UserStatusEnabled
		if !userEnabled {
			abortWithOpenAiMessage(c, http.StatusForbidden, common.TranslateMessage(c, i18n.MsgAuthUserBanned))
			return
		}

		userCache.WriteContext(c)

		userGroup := userCache.Group
		tokenGroup := token.Group
		if tokenGroup != "" {
			// check common.UserUsableGroups[userGroup]
			if _, ok := service.GetUserUsableGroups(userGroup)[tokenGroup]; !ok {
				abortWithOpenAiMessage(c, http.StatusForbidden, fmt.Sprintf("无权访问 %s 分组", tokenGroup))
				return
			}
			// check group in common.GroupRatio
			if !ratio_setting.ContainsGroupRatio(tokenGroup) {
				if tokenGroup != "auto" {
					abortWithOpenAiMessage(c, http.StatusForbidden, fmt.Sprintf("分组 %s 已被弃用", tokenGroup))
					return
				}
			}
			userGroup = tokenGroup
		}
		common.SetContextKey(c, constant.ContextKeyUsingGroup, userGroup)

		err = SetupContextForToken(c, token, parts...)
		if err != nil {
			return
		}
		c.Next()
	}
}

type presentedTokenCandidate struct {
	key   string
	parts []string
}

// presentedTokenCandidates preserves full-token compatibility before applying
// NewAPI's `sk-<key>-<channel>` convention. Existing Relay keys may contain
// hyphens and therefore must win when the complete credential exists.
func presentedTokenCandidates(raw string) []presentedTokenCandidate {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	canonical := strings.TrimPrefix(raw, "sk-")
	candidates := []presentedTokenCandidate{{key: canonical}}
	if raw != canonical {
		candidates = append(candidates, presentedTokenCandidate{key: raw})
	}
	parts := strings.Split(canonical, "-")
	if len(parts) > 1 && parts[0] != "" {
		candidates = append(candidates, presentedTokenCandidate{key: parts[0], parts: parts})
	}
	return candidates
}

func resolvePresentedToken(raw string) (*model.Token, []string, error) {
	return resolvePresentedTokenAgainst(raw, false)
}

func resolvePresentedTokenFromDB(raw string) (*model.Token, []string, error) {
	return resolvePresentedTokenAgainst(raw, true)
}

func resolvePresentedTokenAgainst(raw string, fromDB bool) (*model.Token, []string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil, gorm.ErrRecordNotFound
	}
	seen := make(map[string]struct{})
	for _, candidate := range presentedTokenCandidates(raw) {
		if _, ok := seen[candidate.key]; ok {
			continue
		}
		seen[candidate.key] = struct{}{}
		token, err := model.GetTokenByKey(candidate.key, fromDB)
		if err == nil {
			return token, candidate.parts, nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, err
		}
	}
	return nil, nil, gorm.ErrRecordNotFound
}

// resolvePresentedTokenWithLifecycle keeps Redis for unmanaged/service
// accounts. Managed user credentials are re-resolved from the database after
// a durable lifecycle check, so a delayed stale token-cache fill cannot revive
// a soft-deleted pre-rehire key.
func resolvePresentedTokenWithLifecycle(raw string) (*model.Token, []string, error) {
	token, parts, err := resolvePresentedToken(raw)
	if err != nil {
		return nil, nil, err
	}
	managed, active, _, err := model.CheckSluiceUserLifecycle(token.UserId)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errLifecycleStoreUnavailable, err)
	}
	if !managed {
		return token, parts, nil
	}
	if !active {
		return nil, nil, model.ErrSluiceLifecycleInactive
	}

	durableToken, durableParts, err := resolvePresentedTokenFromDB(raw)
	if err != nil {
		return nil, nil, err
	}
	durableManaged, durableActive, _, err := model.CheckSluiceUserLifecycle(durableToken.UserId)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errLifecycleStoreUnavailable, err)
	}
	if !durableManaged || durableToken.UserId != token.UserId {
		return nil, nil, gorm.ErrRecordNotFound
	}
	if !durableActive {
		return nil, nil, model.ErrSluiceLifecycleInactive
	}
	return durableToken, durableParts, nil
}

func SetupContextForToken(c *gin.Context, token *model.Token, parts ...string) error {
	if token == nil {
		return fmt.Errorf("token is nil")
	}
	c.Set("id", token.UserId)
	c.Set("token_id", token.Id)
	c.Set("token_key", token.Key)
	c.Set("token_name", token.Name)
	c.Set("token_unlimited_quota", token.UnlimitedQuota)
	if !token.UnlimitedQuota {
		c.Set("token_quota", token.RemainQuota)
	}
	if token.ModelLimitsEnabled {
		c.Set("token_model_limit_enabled", true)
		c.Set("token_model_limit", token.GetModelLimitsMap())
	} else {
		c.Set("token_model_limit_enabled", false)
	}
	common.SetContextKey(c, constant.ContextKeyTokenGroup, token.Group)
	common.SetContextKey(c, constant.ContextKeyTokenCrossGroupRetry, token.CrossGroupRetry)
	if token.AutoGroups != "" {
		autoGroups, err := token.GetAutoGroups()
		if err != nil {
			common.SysError(fmt.Sprintf("failed to parse auto groups for token %d: %v", token.Id, err))
			autoGroups = []string{}
			common.SetContextKey(c, constant.ContextKeyTokenAutoGroups, autoGroups)
		} else if len(autoGroups) > 0 {
			common.SetContextKey(c, constant.ContextKeyTokenAutoGroups, autoGroups)
		}
	}
	if len(parts) > 1 {
		if model.IsAdmin(token.UserId) {
			c.Set("specific_channel_id", parts[1])
		} else {
			c.Header("specific_channel_version", "701e3ae1dc3f7975556d354e0675168d004891c8")
			abortWithOpenAiMessage(c, http.StatusForbidden, "普通用户不支持指定渠道")
			return fmt.Errorf("普通用户不支持指定渠道")
		}
	}
	return nil
}
