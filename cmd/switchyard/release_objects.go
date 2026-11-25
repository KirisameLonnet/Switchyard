package main

import (
	"crypto/x509"
	"errors"
	"path/filepath"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"switchyard/internal/adapters/s3release"
)

type releaseObjectsConfig struct {
	Endpoint        string `json:"endpoint"`
	Region          string `json:"region"`
	Bucket          string `json:"bucket"`
	CAPEM           string `json:"caPem"`
	CredentialsFile string `json:"credentialsFile"`
}

type releaseObjectCredentials struct {
	AccessKeyID     string    `json:"accessKeyId"`
	SecretAccessKey string    `json:"secretAccessKey"`
	SessionToken    string    `json:"sessionToken,omitempty"`
	ExpiresAt       time.Time `json:"expiresAt,omitempty"`
}

func openReleaseObjects(config *releaseObjectsConfig) (*s3release.Store, error) {
	if config == nil {
		return nil, nil
	}
	invalid := errors.New("invalid release object storage configuration")
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(config.CAPEM)) || !filepath.IsAbs(config.CredentialsFile) {
		return nil, invalid
	}
	var credentials releaseObjectCredentials
	if readAuthorizeInput(config.CredentialsFile, &credentials, 16<<10) != nil ||
		(credentials.SessionToken == "") != credentials.ExpiresAt.IsZero() {
		return nil, invalid
	}
	return s3release.New(config.Endpoint, config.Region, config.Bucket, aws.Credentials{
		AccessKeyID: credentials.AccessKeyID, SecretAccessKey: credentials.SecretAccessKey, SessionToken: credentials.SessionToken,
		CanExpire: !credentials.ExpiresAt.IsZero(), Expires: credentials.ExpiresAt,
	}, roots)
}
