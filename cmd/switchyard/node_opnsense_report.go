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

func runNodeOPNsenseReport(args []string) error {
	flags := flag.NewFlagSet("node-opnsense-report", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var configFile, receiptFile, readinessFile singleArgument
	flags.Var(&configFile, "config", "")
	flags.Var(&receiptFile, "receipt", "")
	flags.Var(&readinessFile, "readiness", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !configFile.set || receiptFile.set == readinessFile.set {
		return errors.New("usage: switchyard node-opnsense-report --config FILE (--receipt FILE | --readiness FILE)")
	}
	var config nodeReceiptEndpoint
	if readAuthorizeInput(configFile.value, &config, 128<<10) != nil {
		return errors.New("invalid private OPNsense reporting configuration")
	}
	connection, err := openNodeReceiptConnection(config)
	if err != nil {
		return err
	}
	defer connection.Close()
	client := v1.NewRoutedReceiptServiceClient(connection)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if receiptFile.set {
		var value domain.SignedOPNsenseInstallation
		if readAuthorizeInput(receiptFile.value, &value, 16<<10) != nil {
			return domain.ErrOPNsenseReceipt
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		_, err = client.RecordOPNsenseReceipt(ctx, &v1.RecordOPNsenseReceiptRequest{SignedReceipt: raw})
		return err
	}
	var value domain.SignedOPNsenseReadiness
	if readAuthorizeInput(readinessFile.value, &value, 16<<10) != nil {
		return domain.ErrOPNsenseReadiness
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = client.RecordOPNsenseReadiness(ctx, &v1.RecordOPNsenseReadinessRequest{SignedObservation: raw})
	return err
}
