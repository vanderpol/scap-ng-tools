package convert

import "testing"

func TestNormalizeSQLRecordAliases(t *testing.T) {
	cases := []struct {
		name, input, want string
	}{
		{
			name:  "SQL Server display aliases become record names",
			input: "SELECT OBJECT_NAME(major_id) AS [Stored Procedure], dpr.NAME AS [Principal] FROM sys.database_permissions AS dp",
			want:  "SELECT OBJECT_NAME(major_id) AS [stored_procedure], dpr.NAME AS [principal] FROM sys.database_permissions AS dp",
		},
		{
			name:  "quoted camel aliases",
			input: "SELECT a.name AS 'AuditName', s.name AS 'SpecName', d.audit_action_name AS 'ActionName', d.audited_result AS 'Result' FROM sys.server_audits a",
			want:  "SELECT a.name AS 'audit_name', s.name AS 'spec_name', d.audit_action_name AS 'action_name', d.audited_result AS 'result' FROM sys.server_audits a",
		},
		{
			name:  "already canonical and non-select text unchanged",
			input: "SELECT name AS audit_name FROM sys.configurations WHERE name = 'AuditName' -- AS [NotAnAlias]",
			want:  "SELECT name AS audit_name FROM sys.configurations WHERE name = 'AuditName' -- AS [NotAnAlias]",
		},
		{
			name:  "nested aliases only top-level select",
			input: "SELECT CASE WHEN EXISTS (SELECT 1 AS [InnerValue] FROM t) THEN 1 ELSE 0 END AS [OuterValue] FROM t",
			want:  "SELECT CASE WHEN EXISTS (SELECT 1 AS [InnerValue] FROM t) THEN 1 ELSE 0 END AS [outer_value] FROM t",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeSQLRecordAliases(tc.input)
			if err != nil {
				t.Fatalf("normalizeSQLRecordAliases: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNormalizeSQLRecordAliasesRejectsCollision(t *testing.T) {
	if _, err := normalizeSQLRecordAliases("SELECT 1 AS [AuditName], 2 AS [audit_name] FROM sys.objects"); err == nil {
		t.Fatal("expected normalized record-field collision")
	}
}
