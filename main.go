package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"

	auth "oci-proxy/auth"

	clg "github.com/docker/distribution/registry/client/auth/challenge"
)

func updateWWWAuthenticate(resp *http.Response) {
	authresp := resp.Header.Get("WWW-Authenticate")
	if authresp != "" {
		challenges := clg.ResponseChallenges(resp)

		if len(challenges) == 0 {
			return
		}

		challenge := challenges[0]
		scheme := challenge.Scheme
		realm := challenge.Parameters["realm"]
		service := challenge.Parameters["service"]
		scope := challenge.Parameters["scope"]

		realmUrl, err := url.Parse(realm)
		if err != nil {
			return
		}
		realmUrl.Host = "localhost:8443"
		realm = realmUrl.String()

		wwwAuthenticate := fmt.Sprintf("%s realm=\"%s\",service=\"%s\",scope=\"%s\"", scheme, realm, service, scope)

		resp.Header.Set("WWW-Authenticate", wwwAuthenticate)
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
	token, err := tokenProducer.GetToken()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Token %s\n", token)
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

			req.Header.Set("Authorization", "Bearer "+token)

			fmt.Printf("%s %s\n", req.Method, urlStr)
			for key, values := range req.Header {
				fmt.Println("Header: ", key, values)
			}
			fmt.Println("============ END OF REQUEST =============")

		}
		proxy.ModifyResponse = func(resp *http.Response) error {
			resp.Header.Set("Authorization", "Bearer "+token)
			// Www-Authenticate: Bearer realm="https://quay.io/v2/auth",service="quay.io",scope="repository:rh-ee-mdanciu/test:pull"
			updateWWWAuthenticate(resp)

			updateLocation(resp)

			newToken := stripAuthorization(resp)
			if newToken != nil {
				token = *newToken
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
