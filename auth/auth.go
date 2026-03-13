package auth

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	clg "github.com/docker/distribution/registry/client/auth/challenge"
)

type TokenResponse struct {
	Token string `json:"token"`
}

type TokenProducer struct {
	Username   string
	Password   string
	Registry   string
	Repository string
}

func (tp *TokenProducer) challenge() (string, error) {
	authURL := fmt.Sprintf("https://%s/v2", tp.Registry)
	resp, err := http.Get(authURL)
	if err != nil {
		return "", err
	}

	for key, values := range resp.Header {
		fmt.Println("Header: ", key, values)
	}

	if resp.StatusCode == http.StatusUnauthorized {
		challenges := clg.ResponseChallenges(resp)

		if len(challenges) == 0 {
			return "", fmt.Errorf("no challenges found")
		}
		nextUrl := ""

		challenge := challenges[0]
		nextUrl += challenge.Parameters["realm"]
		nextUrl += "?service=" + challenge.Parameters["service"] + "&scope=" + fmt.Sprintf("repository:%s:push,pull", tp.Repository)

		return nextUrl, nil
	}
	return "", nil
}

func (tp *TokenProducer) token(nextUrl string) (string, error) {
	req, err := http.NewRequest("GET", nextUrl, nil)
	if err != nil {
		return "", err
	}

	req.SetBasicAuth(tp.Username, tp.Password)

	client := &http.Client{}

	client.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("auth request failed with status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	var tokenData TokenResponse
	if err := json.Unmarshal(body, &tokenData); err != nil {
		return "", err
	}

	return tokenData.Token, nil

}

func (tp *TokenProducer) GetToken() (string, error) {

	nextUrl, err := tp.challenge()
	if err != nil {
		return "", err
	}

	token, err := tp.token(nextUrl)
	if err != nil {
		return "", err
	}
	return token, nil

}
