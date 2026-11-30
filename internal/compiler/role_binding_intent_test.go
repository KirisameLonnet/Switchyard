package compiler

import (
	"encoding/json"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestRoleBindingIntentCodecRejectsAmbiguityAndUnprovenScope(t *testing.T) {
	raw := roleBindingTestDocument()
	b, err := ParseRoleBindingIntent("tenant", []byte(raw))
	if err != nil || b.Policy.Revision != 4 || b.Management.ConfirmationRevision != 2 {
		t.Fatalf("valid binding: %+v %v", b, err)
	}
	for _, bad := range []string{
		strings.Replace(raw, `"managed":true`, `"managed":false`, 1),
		strings.Replace(raw, `"revision":4`, `"revision":4,"revision":5`, 1),
		strings.Replace(raw, `"subjectId":"role"`, `"SubjectId":"role"`, 1),
		strings.Replace(raw, `"interfaceId":"assigned-id"`, `"interfaceId":"assigned-id","nativeName":"match-by-name"`, 1),
		strings.Replace(raw, `"visibility":"individual"`, `"visibility":"unknown"`, 1),
		strings.Replace(raw, `"revision":4`, `"revision":null`, 1),
		strings.Replace(raw, `"subjectId":"role"`, `"subjectId":"\ud800"`, 1),
		strings.Replace(raw, `"schemaVersion":"switchyard.role-binding.v1"`, `"schemaVersion":"unknown"`, 1),
	} {
		if _, err := ParseRoleBindingIntent("tenant", []byte(bad)); err == nil {
			t.Fatalf("invalid binding accepted: %s", bad)
		}
	}
	if _, err := ParseRoleBindingIntent("other-tenant", []byte(raw)); err == nil {
		t.Fatal("accepted cross-tenant binding")
	}
	unbound := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: b.Subject}
	encoded, _ := json.Marshal(unbound)
	if parsed, err := ParseRoleBindingIntent("tenant", encoded); err != nil || parsed.Managed || parsed.Policy != nil {
		t.Fatalf("unbind codec: %+v %v", parsed, err)
	}
}

func roleBindingTestDocument() string {
	return `{"schemaVersion":"switchyard.role-binding.v1","subject":{"tenantId":"tenant","nodeId":"node","ingressPointId":"point","subjectId":"role"},"managed":true,"policy":{"tenantId":"tenant","resourceId":"package","revision":4,"digest":"` + strings.Repeat("a", 64) + `"},"management":{"interface":{"scope":{"tenantId":"tenant","nodeId":"node","namespaceId":"root","ingressPointId":"point"},"source":{"kind":"linux-netlink","nativeKey":"native-domain"},"interfaceId":"assigned-id"},"confirmationRevision":2,"visibility":"individual","internetDestinations":["::/0","0.0.0.0/0"],"internalDestinations":["203.0.113.0/24"],"managementDestinations":["198.51.100.1/32"]}}`
}
