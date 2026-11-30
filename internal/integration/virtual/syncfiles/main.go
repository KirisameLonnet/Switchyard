// Command syncfiles makes disposable fixture installation and operator edits
// durable before a power test. It must not be used to flush the product's
// pending activation journal after the fault window begins.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"switchyard/internal/platform/durablefile"
)

func syncPath(path string, directory bool) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil || directory != info.IsDir() {
		file.Close()
		return fmt.Errorf("unexpected fixture file type: %s", path)
	}
	return errors.Join(durablefile.Sync(int(file.Fd())), file.Close())
}

func run() error {
	directoriesOnly := flag.Bool("directories-only", false, "synchronize only the named directory inodes")
	flag.Parse()
	if flag.NArg() == 0 {
		return errors.New("at least one absolute fixture path is required")
	}
	for _, root := range flag.Args() {
		if !filepath.IsAbs(root) {
			return errors.New("fixture paths must be absolute")
		}
		if *directoriesOnly {
			if err := syncPath(root, true); err != nil {
				return err
			}
			continue
		}
		var directories []string
		if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				directories = append(directories, path)
				return nil
			}
			if entry.Type().IsRegular() {
				return syncPath(path, false)
			}
			return nil
		}); err != nil {
			return err
		}
		for i := len(directories) - 1; i >= 0; i-- {
			if err := syncPath(directories[i], true); err != nil {
				return err
			}
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
