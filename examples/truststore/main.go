package main

import (
	"crypto/x509"
	"log"
	"os"

	"github.com/pavlo-v-chernykh/keystore-go/v4"
)

func readKeyStore(filename string, password []byte) keystore.KeyStore {
	f, err := os.Open(filename) //nolint:gosec // path is a CLI argument by design
	if err != nil {
		log.Fatal(err)
	}

	defer func() {
		err := f.Close()
		if err != nil {
			log.Fatal(err)
		}
	}()

	ks := keystore.New()

	err = ks.Load(f, password)
	if err != nil {
		log.Fatal(err) //nolint: gocritic
	}

	return ks
}

func main() {
	//nolint: lll
	// go run main.go "/Library/Java/JavaVirtualMachines/adoptopenjdk-8.jdk/Contents/Home/jre/lib/security/cacerts" "changeit"
	if len(os.Args) < 3 { //nolint: mnd
		log.Fatal("usage: <path> <password>")
	}

	ks := readKeyStore(os.Args[1], []byte(os.Args[2]))

	for _, a := range ks.Aliases() {
		tce, err := ks.GetTrustedCertificateEntry(a)
		if err != nil {
			log.Fatal(err)
		}

		cert, err := x509.ParseCertificates(tce.Certificate.Content)
		if err != nil {
			log.Fatal(err)
		}

		log.Println(cert[0].Subject)
	}
}
