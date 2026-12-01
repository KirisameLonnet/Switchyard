//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"os"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"
)

const finalOpenWrtResource = "openwrt-policy"

func finalTopologyFixture() bool {
	return os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == mixedNativeMode && os.Getenv("SWITCHYARD_FINAL_TOPOLOGY") == "1"
}

func extendFinalTopologyACL(t *testing.T, ctx context.Context, store *clientv3.Client, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if _, err := store.RoleGrantPermission(ctx, "fixture-node", key, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
}
