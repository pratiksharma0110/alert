package utils

// currently in dev, the server will log default ip of nepal if nothing is sent in header,
var FakeGeoIP = map[string]string{
	"192.168.1.10": "Nepal",
	"203.0.113.5":  "India",
	"198.51.100.7": "USA",
	"10.0.0.2":     "China",
}

func LookupCountry(ip string) string {
	if country, ok := FakeGeoIP[ip]; ok {
		return country
	}
	return "Unknown"
}
