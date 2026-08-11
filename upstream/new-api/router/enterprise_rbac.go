package router

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/middleware"
	"github.com/QuantumNous/new-api/service"
	"github.com/QuantumNous/new-api/service/authz"
	"github.com/gin-gonic/gin"
)

//go:embed enterprise_permissions.json
var enterprisePermissionManifestJSON []byte

type enterprisePermissionManifest struct {
	SchemaVersion    int                              `json:"schema_version"`
	Permissions      []enterprisePermissionDefinition `json:"permissions"`
	Entries          []enterpriseEntry                `json:"entries"`
	RouteGroups      []enterpriseRouteGroup           `json:"route_groups"`
	MachineEndpoints []enterpriseMachineEndpoint      `json:"machine_endpoints"`
	MachineDataPlane []enterpriseMachineDataPlane     `json:"machine_data_plane"`
	Exemptions       []enterpriseRouteExemption       `json:"exemptions"`
}

type enterprisePermissionDefinition struct {
	Key            string                 `json:"key"`
	Risk           service.EnterpriseRisk `json:"risk"`
	PrincipalClass string                 `json:"principal_class,omitempty"`
}

type enterpriseEntry struct {
	Name           string `json:"name"`
	Host           string `json:"host"`
	Permission     string `json:"permission"`
	PrincipalClass string `json:"principal_class"`
	Auth           string `json:"auth"`
}

type enterpriseRouteGroup struct {
	BasePath string                    `json:"base_path"`
	Legacy   enterpriseLegacySpec      `json:"legacy"`
	Routes   []enterpriseManifestRoute `json:"routes"`
}

type enterpriseManifestRoute struct {
	Method     string                 `json:"method"`
	Path       string                 `json:"path"`
	Permission string                 `json:"permission"`
	Resource   enterpriseResourceSpec `json:"resource"`
	Legacy     *enterpriseLegacySpec  `json:"legacy,omitempty"`
	Audit      bool                   `json:"audit,omitempty"`
	Auth       string                 `json:"auth,omitempty"`
}

type enterpriseResourceSpec struct {
	Type   string `json:"type"`
	Source string `json:"source"`
	Field  string `json:"field,omitempty"`
	ID     string `json:"id,omitempty"`
	Format string `json:"format,omitempty"`
}

type enterpriseLegacySpec struct {
	Mode     string `json:"mode"`
	Resource string `json:"resource,omitempty"`
	Action   string `json:"action,omitempty"`
}

type enterpriseRouteExemption struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type enterpriseMachineEndpoint struct {
	Method         string                 `json:"method"`
	Path           string                 `json:"path"`
	Handler        string                 `json:"handler"`
	Permission     string                 `json:"permission"`
	PrincipalClass string                 `json:"principal_class"`
	Auth           string                 `json:"auth"`
	Resource       enterpriseResourceSpec `json:"resource"`
	Audit          bool                   `json:"audit"`
}

type enterpriseMachineDataPlane struct {
	Prefix         string `json:"prefix"`
	PrincipalClass string `json:"principal_class"`
	Auth           string `json:"auth"`
	Owner          string `json:"owner"`
	Reason         string `json:"reason"`
	IssuedAt       int64  `json:"issued_at"`
	ExpiresAt      int64  `json:"expires_at"`
	ApprovalRef    string `json:"approval_ref"`
}

type enterpriseExpandedRoute struct {
	Method     string
	Path       string
	Permission string
	Risk       service.EnterpriseRisk
	Resource   enterpriseResourceSpec
	Legacy     enterpriseLegacySpec
	Audit      bool
	Auth       string
}

type enterpriseRoutePartition string

const (
	enterprisePrincipalHuman   = "human"
	enterprisePrincipalMachine = "machine"
	enterprisePrincipalService = "service"

	enterpriseDashboardSessionAuth = "dashboard-session"
	enterpriseHybridVideoAuth      = "dashboard-or-opaque-api-key"
	enterpriseOpaqueAPIKeyAuth     = "opaque-api-key"
	enterpriseServiceTokenAuth     = "dedicated-service-token"
	enterpriseSluiceSSOAuth        = "sluice-sso"

	enterprisePartitionHumanFunction   enterpriseRoutePartition = "human-function"
	enterprisePartitionMachineEndpoint enterpriseRoutePartition = "machine-endpoint"
	enterprisePartitionMachineData     enterpriseRoutePartition = "machine-data-plane"
	enterprisePartitionExactExemption  enterpriseRoutePartition = "exact-exemption"
)

var (
	loadedEnterpriseManifest    = mustLoadEnterprisePermissionManifest(enterprisePermissionManifestJSON)
	enterpriseRoutes            = expandEnterpriseRoutes(loadedEnterpriseManifest)
	enterpriseMachineEndpoints  = expandEnterpriseMachineEndpoints(loadedEnterpriseManifest)
	enterpriseMachineDataPlanes = append([]enterpriseMachineDataPlane(nil), loadedEnterpriseManifest.MachineDataPlane...)
	enterpriseExemptions        = expandEnterpriseExemptions(loadedEnterpriseManifest)
)

func mustLoadEnterprisePermissionManifest(raw []byte) enterprisePermissionManifest {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var manifest enterprisePermissionManifest
	if err := decoder.Decode(&manifest); err != nil {
		panic(fmt.Sprintf("invalid enterprise permission manifest: %v", err))
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		panic(fmt.Sprintf("invalid enterprise permission manifest: trailing JSON: %v", err))
	}
	if err := validateEnterprisePermissionManifest(manifest); err != nil {
		panic(fmt.Sprintf("invalid enterprise permission manifest: %v", err))
	}
	return manifest
}

func validateEnterprisePermissionManifest(manifest enterprisePermissionManifest) error {
	if manifest.SchemaVersion != 1 {
		return fmt.Errorf("unsupported schema version %d", manifest.SchemaVersion)
	}
	permissionDefinitions := make(map[string]enterprisePermissionDefinition, len(manifest.Permissions))
	for _, definition := range manifest.Permissions {
		parts := strings.Split(definition.Key, ".")
		if len(parts) != 3 || parts[0] != "newapi" || strings.Contains(definition.Key, "_") || !service.IsValidEnterprisePermission(definition.Key) {
			return fmt.Errorf("invalid permission %q", definition.Key)
		}
		if !service.IsValidEnterpriseRisk(definition.Risk) {
			return fmt.Errorf("invalid risk for permission %q", definition.Key)
		}
		definition.PrincipalClass = enterprisePermissionPrincipalClass(definition)
		if !isEnterprisePrincipalClass(definition.PrincipalClass) {
			return fmt.Errorf("invalid principal class for permission %q", definition.Key)
		}
		if _, duplicate := permissionDefinitions[definition.Key]; duplicate {
			return fmt.Errorf("duplicate permission %q", definition.Key)
		}
		permissionDefinitions[definition.Key] = definition
	}

	if len(manifest.Entries) == 0 {
		return fmt.Errorf("at least one human dashboard entry is required")
	}
	seenEntries := make(map[string]struct{}, len(manifest.Entries))
	seenEntryHosts := make(map[string]struct{}, len(manifest.Entries))
	for _, entry := range manifest.Entries {
		if !isStableEnterpriseIdentifier(entry.Name) || !isStableEnterpriseIdentifier(entry.Host) || entry.PrincipalClass != enterprisePrincipalHuman || entry.Auth != enterpriseSluiceSSOAuth {
			return fmt.Errorf("invalid human dashboard entry %q", entry.Name)
		}
		definition, ok := permissionDefinitions[entry.Permission]
		if !ok || definition.PrincipalClass != enterprisePrincipalHuman {
			return fmt.Errorf("entry %q uses invalid human permission %q", entry.Name, entry.Permission)
		}
		if _, duplicate := seenEntries[entry.Name]; duplicate {
			return fmt.Errorf("duplicate dashboard entry %q", entry.Name)
		}
		if _, duplicate := seenEntryHosts[entry.Host]; duplicate {
			return fmt.Errorf("duplicate dashboard entry host %q", entry.Host)
		}
		seenEntries[entry.Name] = struct{}{}
		seenEntryHosts[entry.Host] = struct{}{}
	}

	if len(manifest.MachineDataPlane) == 0 {
		return fmt.Errorf("at least one machine data-plane prefix is required")
	}
	for index, dataPlane := range manifest.MachineDataPlane {
		if err := validateEnterpriseMachineDataPlane(dataPlane); err != nil {
			return fmt.Errorf("machine data-plane prefix %q: %w", dataPlane.Prefix, err)
		}
		for previous := 0; previous < index; previous++ {
			other := manifest.MachineDataPlane[previous]
			if strings.HasPrefix(dataPlane.Prefix, other.Prefix) || strings.HasPrefix(other.Prefix, dataPlane.Prefix) {
				return fmt.Errorf("overlapping machine data-plane prefixes %q and %q", other.Prefix, dataPlane.Prefix)
			}
		}
	}

	seenRoutes := make(map[string]struct{})
	for _, group := range manifest.RouteGroups {
		if group.BasePath == "" || !strings.HasPrefix(group.BasePath, "/") || strings.ContainsAny(group.BasePath, "\r\n\x00?#") {
			return fmt.Errorf("invalid route group base path %q", group.BasePath)
		}
		if err := validateEnterpriseLegacySpec(group.Legacy); err != nil {
			return fmt.Errorf("route group %q: %w", group.BasePath, err)
		}
		for _, route := range group.Routes {
			method := strings.ToUpper(strings.TrimSpace(route.Method))
			if !isEnterpriseManifestMethod(method) {
				return fmt.Errorf("invalid method %q", route.Method)
			}
			fullPath, err := joinEnterpriseManifestPath(group.BasePath, route.Path)
			if err != nil {
				return err
			}
			key := method + " " + fullPath
			if _, duplicate := seenRoutes[key]; duplicate {
				return fmt.Errorf("duplicate route %q", key)
			}
			seenRoutes[key] = struct{}{}
			definition, ok := permissionDefinitions[route.Permission]
			if !ok || definition.PrincipalClass != enterprisePrincipalHuman {
				return fmt.Errorf("human route %q uses invalid human permission %q", key, route.Permission)
			}
			if err := validateEnterpriseResourceSpec(route.Resource); err != nil {
				return fmt.Errorf("route %q: %w", key, err)
			}
			legacy := group.Legacy
			if route.Legacy != nil {
				legacy = *route.Legacy
			}
			if err := validateEnterpriseLegacySpec(legacy); err != nil {
				return fmt.Errorf("route %q: %w", key, err)
			}
			auth := enterpriseHumanRouteAuth(route)
			if auth != enterpriseDashboardSessionAuth && auth != enterpriseHybridVideoAuth {
				return fmt.Errorf("route %q uses invalid human auth %q", key, auth)
			}
			_, underMachinePrefix := enterpriseRawMachineDataPlaneForPath(manifest.MachineDataPlane, fullPath)
			if underMachinePrefix != (auth == enterpriseHybridVideoAuth) {
				return fmt.Errorf("route %q must declare exactly one dashboard-or-token adapter when it overlaps the machine data plane", key)
			}
		}
	}

	if len(manifest.MachineEndpoints) == 0 {
		return fmt.Errorf("at least one machine endpoint is required")
	}
	for _, endpoint := range manifest.MachineEndpoints {
		method := strings.ToUpper(strings.TrimSpace(endpoint.Method))
		if !isEnterpriseManifestMethod(method) || !isExactEnterpriseManifestPath(endpoint.Path) {
			return fmt.Errorf("invalid machine endpoint %q %q", endpoint.Method, endpoint.Path)
		}
		key := method + " " + endpoint.Path
		if _, duplicate := seenRoutes[key]; duplicate {
			return fmt.Errorf("duplicate route partition %q", key)
		}
		definition, ok := permissionDefinitions[endpoint.Permission]
		if !ok || definition.PrincipalClass != enterprisePrincipalService {
			return fmt.Errorf("machine endpoint %q uses invalid service permission %q", key, endpoint.Permission)
		}
		if endpoint.PrincipalClass != enterprisePrincipalService || endpoint.Auth != enterpriseServiceTokenAuth || !isStableEnterpriseIdentifier(endpoint.Handler) || !endpoint.Audit {
			return fmt.Errorf("machine endpoint %q has an invalid service authority contract", key)
		}
		if err := validateEnterpriseResourceSpec(endpoint.Resource); err != nil {
			return fmt.Errorf("machine endpoint %q: %w", key, err)
		}
		if _, underMachinePrefix := enterpriseRawMachineDataPlaneForPath(manifest.MachineDataPlane, endpoint.Path); underMachinePrefix {
			return fmt.Errorf("machine endpoint %q overlaps opaque-key data plane", key)
		}
		seenRoutes[key] = struct{}{}
	}

	seenExemptions := make(map[string]struct{})
	for _, exemption := range manifest.Exemptions {
		method := strings.ToUpper(strings.TrimSpace(exemption.Method))
		if !isEnterpriseManifestMethod(method) || !isExactEnterpriseManifestPath(exemption.Path) || !isBoundedEnterpriseReason(exemption.Reason) {
			return fmt.Errorf("invalid route exemption %q %q", exemption.Method, exemption.Path)
		}
		key := method + " " + exemption.Path
		if _, mapped := seenRoutes[key]; mapped {
			return fmt.Errorf("route %q is both classified and exempt", key)
		}
		if _, duplicate := seenExemptions[key]; duplicate {
			return fmt.Errorf("duplicate route exemption %q", key)
		}
		if _, underMachinePrefix := enterpriseRawMachineDataPlaneForPath(manifest.MachineDataPlane, exemption.Path); underMachinePrefix {
			return fmt.Errorf("exact exemption %q overlaps opaque-key data plane", key)
		}
		seenExemptions[key] = struct{}{}
	}
	return nil
}

func enterprisePermissionPrincipalClass(definition enterprisePermissionDefinition) string {
	if definition.PrincipalClass == "" {
		return enterprisePrincipalHuman
	}
	return definition.PrincipalClass
}

func isEnterprisePrincipalClass(value string) bool {
	return value == enterprisePrincipalHuman || value == enterprisePrincipalMachine || value == enterprisePrincipalService
}

func enterpriseHumanRouteAuth(route enterpriseManifestRoute) string {
	if route.Auth == "" {
		return enterpriseDashboardSessionAuth
	}
	return route.Auth
}

func validateEnterpriseMachineDataPlane(dataPlane enterpriseMachineDataPlane) error {
	if dataPlane.PrincipalClass != enterprisePrincipalMachine || dataPlane.Auth != enterpriseOpaqueAPIKeyAuth {
		return fmt.Errorf("machine data plane must require an opaque API key")
	}
	if !strings.HasPrefix(dataPlane.Prefix, "/") || !strings.HasSuffix(dataPlane.Prefix, "/") || strings.ContainsAny(dataPlane.Prefix, "\r\n\x00?#*") {
		return fmt.Errorf("prefix must be an exact slash-delimited path prefix without wildcards")
	}
	if !isStableEnterpriseIdentifier(dataPlane.Owner) || !isStableEnterpriseIdentifier(dataPlane.ApprovalRef) || !isBoundedEnterpriseReason(dataPlane.Reason) {
		return fmt.Errorf("owner, reason, or approval reference is invalid")
	}
	if dataPlane.IssuedAt <= 0 || dataPlane.ExpiresAt <= dataPlane.IssuedAt {
		return fmt.Errorf("expires_at must be after issued_at")
	}
	return nil
}

func isExactEnterpriseManifestPath(path string) bool {
	return path != "" && strings.HasPrefix(path, "/") && !strings.ContainsAny(path, "\r\n\x00?#*")
}

func isBoundedEnterpriseReason(reason string) bool {
	return reason != "" && len(reason) <= 256 && strings.TrimSpace(reason) == reason && !strings.ContainsAny(reason, "\r\n\x00")
}

func enterpriseRawMachineDataPlaneForPath(dataPlanes []enterpriseMachineDataPlane, path string) (enterpriseMachineDataPlane, bool) {
	for _, dataPlane := range dataPlanes {
		if strings.HasPrefix(path, dataPlane.Prefix) {
			return dataPlane, true
		}
	}
	return enterpriseMachineDataPlane{}, false
}

func validateEnterpriseResourceSpec(spec enterpriseResourceSpec) error {
	if spec.Type == "any" || !service.IsValidEnterpriseResource(service.EnterpriseResource{Type: spec.Type, ID: "*"}) {
		return fmt.Errorf("invalid resource type %q", spec.Type)
	}
	switch spec.Source {
	case "collection", "principal":
		if spec.Field != "" || spec.ID != "" || spec.Format != "" {
			return fmt.Errorf("resource source %q has unexpected attributes", spec.Source)
		}
	case "path", "query", "body":
		if !isSafeEnterpriseField(spec.Field) || spec.ID != "" || (spec.Format != "" && spec.Format != "integer" && spec.Format != "identifier") {
			return fmt.Errorf("invalid %s resource selector", spec.Source)
		}
	case "static":
		if spec.Field != "" || spec.Format != "" || !isStableEnterpriseIdentifier(spec.ID) {
			return fmt.Errorf("invalid static resource selector")
		}
	default:
		return fmt.Errorf("invalid resource source %q", spec.Source)
	}
	return nil
}

func validateEnterpriseLegacySpec(spec enterpriseLegacySpec) error {
	switch spec.Mode {
	case "authenticated", "admin", "root":
		if spec.Resource != "" || spec.Action != "" {
			return fmt.Errorf("legacy mode %q has unexpected permission", spec.Mode)
		}
	case "casbin":
		if spec.Resource == "" || spec.Action == "" {
			return fmt.Errorf("legacy casbin policy is incomplete")
		}
	default:
		return fmt.Errorf("invalid legacy mode %q", spec.Mode)
	}
	return nil
}

func expandEnterpriseRoutes(manifest enterprisePermissionManifest) map[string]enterpriseExpandedRoute {
	permissionRisks := make(map[string]service.EnterpriseRisk, len(manifest.Permissions))
	for _, definition := range manifest.Permissions {
		permissionRisks[definition.Key] = definition.Risk
	}
	routes := make(map[string]enterpriseExpandedRoute)
	for _, group := range manifest.RouteGroups {
		for _, route := range group.Routes {
			method := strings.ToUpper(route.Method)
			fullPath, _ := joinEnterpriseManifestPath(group.BasePath, route.Path)
			legacy := group.Legacy
			if route.Legacy != nil {
				legacy = *route.Legacy
			}
			routes[method+" "+fullPath] = enterpriseExpandedRoute{
				Method: method, Path: fullPath, Permission: route.Permission,
				Risk: permissionRisks[route.Permission], Resource: route.Resource,
				Legacy: legacy, Audit: route.Audit, Auth: enterpriseHumanRouteAuth(route),
			}
		}
	}
	return routes
}

func expandEnterpriseMachineEndpoints(manifest enterprisePermissionManifest) map[string]enterpriseMachineEndpoint {
	endpoints := make(map[string]enterpriseMachineEndpoint, len(manifest.MachineEndpoints))
	for _, endpoint := range manifest.MachineEndpoints {
		endpoints[strings.ToUpper(endpoint.Method)+" "+endpoint.Path] = endpoint
	}
	return endpoints
}

func expandEnterpriseExemptions(manifest enterprisePermissionManifest) map[string]string {
	exemptions := make(map[string]string, len(manifest.Exemptions))
	for _, exemption := range manifest.Exemptions {
		exemptions[strings.ToUpper(exemption.Method)+" "+exemption.Path] = exemption.Reason
	}
	return exemptions
}

func enterpriseRouteExemptionReason(method, path string) (string, bool) {
	reason, ok := enterpriseExemptions[strings.ToUpper(method)+" "+path]
	return reason, ok
}

func enterpriseMachineDataPlaneForRoute(method, path string) (enterpriseMachineDataPlane, bool) {
	key := strings.ToUpper(method) + " " + path
	if _, mapped := enterpriseRoutes[key]; mapped {
		return enterpriseMachineDataPlane{}, false
	}
	if _, endpoint := enterpriseMachineEndpoints[key]; endpoint {
		return enterpriseMachineDataPlane{}, false
	}
	if _, exempt := enterpriseExemptions[key]; exempt {
		return enterpriseMachineDataPlane{}, false
	}
	return enterpriseRawMachineDataPlaneForPath(enterpriseMachineDataPlanes, path)
}

func enterpriseRoutePartitionFor(method, path string) (enterpriseRoutePartition, string, bool) {
	key := strings.ToUpper(method) + " " + path
	if _, mapped := enterpriseRoutes[key]; mapped {
		return enterprisePartitionHumanFunction, key, true
	}
	if endpoint, ok := enterpriseMachineEndpoints[key]; ok {
		return enterprisePartitionMachineEndpoint, endpoint.Permission, true
	}
	if reason, ok := enterpriseRouteExemptionReason(method, path); ok {
		return enterprisePartitionExactExemption, reason, true
	}
	if dataPlane, ok := enterpriseMachineDataPlaneForRoute(method, path); ok {
		return enterprisePartitionMachineData, dataPlane.Prefix, true
	}
	return "", "", false
}

func requireEnterpriseRoutePermission() gin.HandlerFunc {
	return func(c *gin.Context) {
		route, ok := enterpriseRoutes[c.Request.Method+" "+c.FullPath()]
		if !ok {
			middleware.RequireEnterprisePermission(middleware.RoutePolicy{})(c)
			return
		}
		middleware.RequireEnterprisePermission(routePolicy(route))(c)
	}
}

// requireDashboardOrTokenEnterpriseRoutePermission keeps the opaque API-key
// branch scoped by TokenAuth while applying the same strong PEP to dashboard
// sessions. TokenOrUserAuth sets token_id only after validating an opaque key.
func requireDashboardOrTokenEnterpriseRoutePermission() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, ok := middleware.GetDashboardPrincipal(c); !ok && c.GetInt("token_id") > 0 {
			c.Next()
			return
		}
		requireEnterpriseRoutePermission()(c)
	}
}

func useEnterpriseRoutePolicies(group *gin.RouterGroup) {
	group.Use(middleware.UserAuth(), requireEnterpriseRoutePermission())
}

func enterpriseRouteHandlers(extra ...gin.HandlerFunc) []gin.HandlerFunc {
	handlers := []gin.HandlerFunc{middleware.UserAuth(), requireEnterpriseRoutePermission()}
	return append(handlers, extra...)
}

func routePolicy(route enterpriseExpandedRoute) middleware.RoutePolicy {
	return middleware.RoutePolicy{
		Permission: route.Permission,
		Risk:       route.Risk,
		Resource:   enterpriseResourceResolver(route.Resource),
		Legacy:     enterpriseLegacyResolver(route.Legacy),
		Audit:      route.Audit || (isMutationMethod(route.Method) && (route.Legacy.Mode != "authenticated" || route.Risk == service.EnterpriseRiskCritical)),
	}
}

func enterpriseResourceResolver(spec enterpriseResourceSpec) func(*gin.Context) (service.EnterpriseResource, error) {
	return func(c *gin.Context) (service.EnterpriseResource, error) {
		resource := service.EnterpriseResource{Type: spec.Type}
		var raw any
		switch spec.Source {
		case "collection":
			resource.ID = "*"
			return resource, nil
		case "principal":
			principal, ok := middleware.GetDashboardPrincipal(c)
			if !ok {
				return service.EnterpriseResource{}, fmt.Errorf("dashboard principal missing")
			}
			resource.ID = principal.Subject
			if resource.ID == "" {
				resource.ID = strconv.Itoa(principal.UserID)
			}
			return resource, nil
		case "path":
			raw = c.Param(spec.Field)
		case "query":
			raw = c.Query(spec.Field)
		case "body":
			var payload map[string]any
			if err := common.UnmarshalBodyReusable(c, &payload); err != nil {
				return service.EnterpriseResource{}, fmt.Errorf("invalid authorization resource body")
			}
			raw = nestedEnterpriseBodyValue(payload, spec.Field)
		case "static":
			raw = spec.ID
		default:
			return service.EnterpriseResource{}, fmt.Errorf("invalid authorization resource source")
		}
		identifier, err := normalizeEnterpriseResourceIdentifier(raw, spec.Format)
		if err != nil {
			return service.EnterpriseResource{}, err
		}
		resource.ID = identifier
		return resource, nil
	}
}

func enterpriseLegacyResolver(spec enterpriseLegacySpec) func(*gin.Context) bool {
	return func(c *gin.Context) bool {
		switch spec.Mode {
		case "authenticated":
			return c.GetInt("id") > 0
		case "admin":
			return c.GetInt("role") >= common.RoleAdminUser
		case "root":
			return c.GetInt("role") >= common.RoleRootUser
		case "casbin":
			return authz.Can(c.GetInt("id"), c.GetInt("role"), authz.Permission{Resource: spec.Resource, Action: spec.Action})
		default:
			return false
		}
	}
}

func nestedEnterpriseBodyValue(payload map[string]any, field string) any {
	var current any = payload
	for _, segment := range strings.Split(field, ".") {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current, ok = object[segment]
		if !ok {
			return nil
		}
	}
	return current
}

func normalizeEnterpriseResourceIdentifier(value any, format string) (string, error) {
	var raw string
	switch typed := value.(type) {
	case string:
		raw = typed
	case float64:
		if typed != float64(int64(typed)) {
			return "", fmt.Errorf("resource identifier is not an integer")
		}
		raw = strconv.FormatInt(int64(typed), 10)
	case json.Number:
		raw = typed.String()
	case int:
		raw = strconv.Itoa(typed)
	case int64:
		raw = strconv.FormatInt(typed, 10)
	default:
		return "", fmt.Errorf("resource identifier missing")
	}
	raw = strings.TrimSpace(raw)
	if format == "integer" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed <= 0 {
			return "", fmt.Errorf("resource identifier is not a positive integer")
		}
		raw = strconv.FormatInt(parsed, 10)
	}
	if !isStableEnterpriseIdentifier(raw) {
		return "", fmt.Errorf("resource identifier is invalid")
	}
	return raw, nil
}

func isStableEnterpriseIdentifier(value string) bool {
	if value == "" || len(value) > 256 || strings.TrimSpace(value) != value || strings.Contains(value, "://") {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("-_.:@", character) {
			continue
		}
		return false
	}
	return true
}

func isSafeEnterpriseField(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, segment := range strings.Split(value, ".") {
		if segment == "" || !isStableEnterpriseIdentifier(segment) {
			return false
		}
	}
	return true
}

func joinEnterpriseManifestPath(basePath, relativePath string) (string, error) {
	if relativePath == "" {
		return "", fmt.Errorf("empty route path under %q", basePath)
	}
	if strings.ContainsAny(relativePath, "\r\n\x00?#") {
		return "", fmt.Errorf("invalid route path %q", relativePath)
	}
	base := strings.TrimRight(basePath, "/")
	if relativePath == "/" {
		return base + "/", nil
	}
	return base + "/" + strings.TrimLeft(relativePath, "/"), nil
}

func isEnterpriseManifestMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isMutationMethod(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete
}
