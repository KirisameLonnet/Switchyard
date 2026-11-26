package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func runNodeOpenWrtReport(args []string) error {
	flags := flag.NewFlagSet("node-openwrt-report", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, receiptFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&receiptFile, "receipt", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || !receiptFile.set {
		return errors.New("usage: switchyard node-openwrt-report --config FILE --receipt FILE")
	}
	var config nodeReceiptEndpoint
	var receipt domain.SignedOpenWrtBlockInstallation
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil || readAuthorizeInput(receiptFile.value, &receipt, 16<<10) != nil {
		return errors.New("invalid private OpenWrt reporting input")
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	connection, err := openNodeReceiptConnection(config)
	if err != nil {
		return err
	}
	defer connection.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	_, err = v1.NewRoutedReceiptServiceClient(connection).RecordOpenWrtBlockReceipt(ctx, &v1.RecordOpenWrtBlockReceiptRequest{SignedReceipt: raw})
	return err
}
