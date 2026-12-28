package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/showcode1024/singbox-auto/singbox-plus/internal/fsutil"
)

func groupID(p Paths) (int, error) {
	if p.Root != "" {
		return -1, nil
	}
	group, err := user.LookupGroup("sing-box")
	if err != nil {
		return -1, err
	}
	return strconv.Atoi(group.Gid)
}

func syncDir(dir string) error {
	return fsutil.SyncDir(dir)
}

// Atomic writes on the destination filesystem. Never change the permissions
// of an existing parent (it can be /root or /etc/sing-box).
func Atomic(path string, data []byte, mode os.FileMode, gid int) error {
	return fsutil.AtomicWrite(path, data, mode, gid)
}

func certificate(host string) ([]byte, []byte, error) {
	if host == "" {
		return nil, nil, fmt.Errorf("TUIC SNI 为空")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: host}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(3650 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(host); ip != nil {
		cert.IPAddresses = []net.IP{ip}
	} else {
		cert.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	priv, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}), nil
}

func optional(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

func credentials(s object, p Paths) (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, n := range records(s, "nodes") {
		if protocol(n) != "tuic" {
			continue
		}
		host := str(s, "tuic_sni")
		for _, path := range []string{p.Cert, p.Key, p.SNI} {
			data, err := optional(path)
			if err != nil {
				return nil, err
			}
			files[path] = data
		}
		old := strings.TrimSpace(string(files[p.SNI]))
		if files[p.Cert] == nil || files[p.Key] == nil || old != host {
			cert, key, err := certificate(host)
			if err != nil {
				return nil, err
			}
			files[p.Cert] = cert
			files[p.Key] = key
		}
		if _, err := tls.X509KeyPair(files[p.Cert], files[p.Key]); err != nil {
			return nil, fmt.Errorf("证书和私钥验证失败: %w", err)
		}
		files[p.SNI] = []byte(host)
		break
	}
	return files, nil
}
