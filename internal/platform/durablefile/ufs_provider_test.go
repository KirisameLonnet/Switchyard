package durablefile

import (
	"strings"
	"testing"
)

const providerFixture = `<mesh>
<class><name>DISK</name>
 <geom id="disk"><name>vtbd7</name><provider id="raw"><name>vtbd7</name></provider></geom>
 <geom id="other"><name>vtbd99</name><provider id="unrelated"><name>vtbd99</name></provider></geom>
</class>
<class><name>PART</name><geom id="partition"><name>vtbd7</name>
 <consumer><provider ref="raw"/></consumer><provider id="part"><name>vtbd7s1a</name></provider>
</geom></class>
<class><name>LABEL</name><geom id="label"><name>vtbd7s1a</name>
 <consumer><provider ref="part"/></consumer><provider id="labelled"><name>ufs/operator-label</name></provider>
</geom></class>
</mesh>`

func TestUFSStorageUsesKernelAncestry(t *testing.T) {
	for _, mounted := range []string{"/dev/ufs/operator-label", "/dev/vtbd7s1a", "/dev/vtbd7"} {
		disk, err := ufsVirtIODisk(mounted, providerFixture)
		if err != nil || disk != "7" {
			t.Fatalf("%s selected disk %q: %v", mounted, disk, err)
		}
	}
	// A label resembling another drive must still resolve to its real provider.
	topology := strings.ReplaceAll(providerFixture, "ufs/operator-label", "ufs/vtbd99")
	disk, err := ufsVirtIODisk("/dev/ufs/vtbd99", topology)
	if err != nil || disk != "7" {
		t.Fatalf("display label selected backing disk %q: %v", disk, err)
	}
}

func TestUnverifiedUFSStorageIsRejected(t *testing.T) {
	cases := map[string]struct{ mounted, topology string }{
		"unknown intermediate cache": {"/dev/ufs/operator-label", strings.ReplaceAll(providerFixture, "<name>PART</name>", "<name>CACHE</name>")},
		"absent label":               {"/dev/ufs/missing", providerFixture},
		"non-device source":          {"ufs/operator-label", providerFixture},
		"unknown disk driver":        {"/dev/ufs/operator-label", strings.Replace(providerFixture, "<name>vtbd7</name>", "<name>ada7</name>", 1)},
		"dangling backing":           {"/dev/ufs/operator-label", strings.ReplaceAll(providerFixture, `ref="part"`, `ref="absent"`)},
		"cycle":                      {"/dev/ufs/operator-label", strings.ReplaceAll(providerFixture, `ref="part"`, `ref="labelled"`)},
		"multiple backing disks":     {"/dev/ufs/operator-label", strings.ReplaceAll(providerFixture, `<consumer><provider ref="part"/></consumer>`, `<consumer><provider ref="part"/></consumer><consumer><provider ref="unrelated"/></consumer>`)},
		"duplicate provider id":      {"/dev/ufs/operator-label", strings.ReplaceAll(providerFixture, `id="unrelated"`, `id="part"`)},
		"duplicate provider name":    {"/dev/ufs/operator-label", strings.ReplaceAll(providerFixture, "<name>vtbd99</name>", "<name>vtbd7</name>")},
		"truncated topology":         {"/dev/ufs/operator-label", providerFixture[:len(providerFixture)-8]},
		"oversized topology":         {"/dev/ufs/operator-label", strings.Repeat(" ", (4<<20)+1)},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			if disk, err := ufsVirtIODisk(test.mounted, test.topology); err == nil || disk != "" {
				t.Fatalf("unverified storage accepted: %q %v", disk, err)
			}
		})
	}
}
