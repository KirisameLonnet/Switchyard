//go:build linux || freebsd

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"

	"golang.org/x/sys/unix"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type nativeImportDocument struct {
	format, path string
}

func nativeImportDocuments(platform domain.NodeEnrollmentPlatform) []nativeImportDocument {
	switch platform {
	case domain.NodeEnrollmentOpenWrt:
		return []nativeImportDocument{{"uci-network.v1", "/etc/config/network"}, {"bird-static.v1", "/etc/bird.conf"}}
	case domain.NodeEnrollmentOPNsense:
		return []nativeImportDocument{{"opnsense-filter.v1", "/conf/config.xml"}, {"bird-static.v1", "/usr/local/etc/bird.conf"}}
	case domain.NodeEnrollmentLinux:
		return []nativeImportDocument{{"bird-static.v1", "/etc/bird/bird.conf"}}
	default:
		return nil
	}
}

// PollNativePolicyImport performs one small node-local read/convert/report
// cycle on the existing inventory mTLS connection. Offered source IDs only
// select fixed native files for the configured platform.
func PollNativePolicyImport(ctx context.Context, client v1.NativePolicyImportNodeServiceClient, scope domain.NodeRecoveryScope, platform domain.NodeEnrollmentPlatform) error {
	return pollNativePolicyImports(ctx, client, scope, nativeImportDocuments(platform))
}

func pollNativePolicyImports(ctx context.Context, client v1.NativePolicyImportNodeServiceClient, scope domain.NodeRecoveryScope, docs []nativeImportDocument) error {
	available := make([]string, 0, len(docs))
	for _, doc := range docs {
		if info, err := os.Lstat(doc.path); err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= compiler.MaxNativeImportBytes {
			available = append(available, doc.format)
		}
	}
	slices.Sort(available)
	sources, _ := json.Marshal(available)
	poll, err := client.PollNativePolicyImport(ctx, &v1.PollNativePolicyImportRequest{AvailableSources: sources})
	if err != nil || len(poll.GetJobJson()) == 0 {
		return err
	}
	var task compiler.NativeImportTask
	raw := poll.GetJobJson()
	if len(raw) > compiler.MaxNativeImportTransferBytes || json.Unmarshal(raw, &task) != nil || !task.Valid() ||
		task.Catalog.TenantID != scope.TenantID || task.Catalog.NodeID != scope.NodeID || task.Catalog.NamespaceID != scope.NamespaceID {
		return errors.New("invalid native import task")
	}
	canonical, _ := json.Marshal(task)
	if !bytes.Equal(canonical, raw) {
		return errors.New("invalid native import task encoding")
	}
	result := compiler.NativeImportResult{ID: task.ID, State: "unavailable"}
	for _, doc := range docs {
		if doc.format != task.Catalog.Format || !slices.Contains(available, doc.format) {
			continue
		}
		source, err := readNativeImportDocument(doc.path)
		if err == nil {
			result = compiler.ExecuteNativeImportTask(task, source)
			clear(source)
		}
		break
	}
	canonical, err = json.Marshal(result)
	if err != nil {
		return err
	}
	if len(canonical) > compiler.MaxNativeImportTransferBytes {
		canonical, _ = json.Marshal(compiler.NativeImportResult{ID: task.ID, State: "unsupported"})
	}
	_, err = client.ReportNativePolicyImport(ctx, &v1.ReportNativePolicyImportRequest{ResultJson: canonical})
	return err
}

func readNativeImportDocument(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "native-import-source")
	if file == nil {
		_ = unix.Close(fd)
		return nil, errors.New("native policy file is unavailable")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > compiler.MaxNativeImportBytes {
		return nil, errors.New("native policy file is unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(file, compiler.MaxNativeImportBytes+1))
	if err != nil || len(data) == 0 || len(data) > compiler.MaxNativeImportBytes {
		clear(data)
		return nil, errors.New("native policy file is unavailable")
	}
	return data, nil
}
