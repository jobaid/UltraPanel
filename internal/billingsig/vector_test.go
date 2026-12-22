package billingsig

// vectorMAC was computed independently with openssl:
//
//	printf %s "1700000000\nnonce-0123456789\nPOST\n/api/v1/provisioning/accounts\n{\"external_id\":\"abc\"}" | openssl dgst -sha256 -hmac test-key
const vectorMAC = "75d1e296bf0dea39eabd1fb7daf1f7bcb64d24a567464da8617c56ca6faa7cca"
