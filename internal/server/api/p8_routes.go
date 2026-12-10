package api

// gaps-p8 routes. Each area registers its own routes from its own file so the
// shared route table carries one line for the whole package.
func (s *Server) p8Routes() {
	s.p8AuditRoutes()           // p8_audit.go: GC2
	s.p8RemoteRoutes()          // p8_remote.go: GB8
	s.p8ComplianceRoutes()      // p8_compliance.go: GB9
	s.p8ReportPackRoutes()      // p8_reportpacks.go: GC3
	s.p8ReportPackTrustRoutes() // reportpack_trust.go: R2 (G-83/85/87)
	s.p8RetentionRoutes()       // p8_retention.go: GC10
	s.p8AgentSecurityRoutes()   // p8_agentsecurity.go: GC5
	s.p8ApprovalRoutes()        // p8_approvals.go: GC6
	s.toolRoutes()              // tool_connections.go: PRD Part D 20
}
