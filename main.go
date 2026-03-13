package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"

	auth "oci-proxy/auth"
)

func handleChallenge(tokenProducer *auth.TokenProducer, resp *http.Response) {
	// Www-Authenticate: Bearer realm="https://quay.io/v2/auth",service="quay.io",scope="repository:rh-ee-mdanciu/test:pull"

	authresp := resp.Header.Get("WWW-Authenticate")
	if authresp != "" {
		resp.Header.Del("WWW-Authenticate")
	}

}

func updateLocation(resp *http.Response) {
	loc := resp.Header.Get("Location")
	fmt.Printf("Original Location %s\n", loc)
	if loc == "" {
		return
	}
	locUrl, err := url.Parse(loc)
	if err != nil || locUrl.Host == "" {
		return
	}
	locUrl.Host = "localhost:8443"
	loc = locUrl.String()

	resp.Header.Set("Location", loc)

}

func stripAuthorization(resp *http.Response) *string {
	auth := resp.Header.Get("Authorization")
	if auth == "" {
		return nil
	}
	newToken := auth[len("Bearer "):]
	resp.Header.Del("Authorization")
	return &newToken
}

func handler() http.HandlerFunc {
	tokenProducer := auth.TokenProducer{
		Username:   "rh-ee-mdanciu+test",
		Password:   "QIKJQWMQQH57M2PQRW7WFC8067XZ76ZSK7IFYLW7MPZV21765IAJNH5MB46DWUTF",
		Registry:   "quay.io",
		Repository: "rh-ee-mdanciu/test",
	}

	target, err := url.Parse("https://quay.io")
	if err != nil {
		log.Fatal(err)
	}

	return func(w http.ResponseWriter, r *http.Request) {

		proxy := httputil.NewSingleHostReverseProxy(target)
		proxy.Director = func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host
			fmt.Println("============ INCOMING REQUEST =============")

			urlStr := r.URL.String()
			if tokenProducer.Token == "" {
				err := tokenProducer.GetToken()
				if err != nil {
					http.Error(w, err.Error(), http.StatusUnauthorized)
					return
				}
			}

			req.Header.Set("Authorization", "Bearer "+tokenProducer.Token)

			fmt.Printf("%s %s\n", req.Method, urlStr)
			for key, values := range req.Header {
				fmt.Println("Header: ", key, values)
			}
			fmt.Println("============ END OF REQUEST =============")

		}
		proxy.ModifyResponse = func(resp *http.Response) error {
			handleChallenge(&tokenProducer, resp)

			updateLocation(resp)

			newToken := stripAuthorization(resp)
			if newToken != nil {
				tokenProducer.Token = *newToken
			}

			fmt.Println("============ Response =============")
			fmt.Println("Status: ", resp.Status)
			for key, values := range resp.Header {
				fmt.Println("Header: ", key, values)
			}
			fmt.Println("============ END OF Response =============")
			fmt.Println("")
			fmt.Println("")
			return nil
		}
		proxy.ServeHTTP(w, r)

	}
}

func main() {

	http.HandleFunc("/", handler())
	log.Println("Starting HTTPS server on :8443")
	log.Fatal(http.ListenAndServeTLS(":8443", "cert.pem", "key.pem", nil))
}
