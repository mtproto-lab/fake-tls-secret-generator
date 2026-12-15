module github.com/mtproto-lab/fake-tls-secret-generator

go 1.24

require github.com/mtproto-lab/mtproto-proxy-checker v0.1.0

// Local development replace: remove and run `go get github.com/mtproto-lab/mtproto-proxy-checker@v0.1.0 && go mod tidy`
// after tagging v0.1.0 in mtproto-proxy-checker.
replace github.com/mtproto-lab/mtproto-proxy-checker => ../mtproto-proxy-checker
