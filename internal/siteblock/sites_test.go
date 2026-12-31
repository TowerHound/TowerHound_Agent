package siteblock

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestParseSites(t *testing.T) {
	want := []Site{
		{"example.com", "/home/u/public_html", netip.MustParseAddr("192.0.2.10")},
		{"addon.example", "/home/u/addon.example", netip.MustParseAddr("192.0.2.10")},
		{"shop.example.com", "/home/u/public_html/shop", netip.Addr{}},
	}
	grouped := `{"result":{"status":1,"data":{
		"main_domain":{"domain":"example.com","documentroot":"/home/u/public_html","ip":"192.0.2.10"},
		"addon_domains":[{"domain":"addon.example","documentroot":"/home/u/addon.example/","ip":"192.0.2.10"}],
		"parked_domains":[{"domain":"parked.example","documentroot":"/home/u/parked"}],
		"sub_domains":[{"domain":"shop.example.com","documentroot":"/home/u/public_html/shop"},
			{"domain":"addon.example.com","documentroot":"/home/u/addon.example"},{"domain":"broken.example.com"}]}}}`
	list := `{"result":{"status":1,"data":[
		{"domain":"example.com","documentroot":"/home/u/public_html","ip":"192.0.2.10"},
		{"domain":"addon.example","documentroot":"/home/u/addon.example","ip":"192.0.2.10"},
		{"domain":"shop.example.com","documentroot":"/home/u/public_html/shop"}]}}`
	for _, in := range []string{grouped, list} {
		if got, err := parseSites([]byte(in)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%v %v", got, err)
		}
	}
	for _, in := range []string{``, `{}`, `{"result":{"status":0,"errors":["no"],"data":null}}`, `{"result":{"status":1,"data":{}}}`, `{"result":{"status":1,"data":"x"}}`} {
		if got, err := parseSites([]byte(in)); err == nil {
			t.Errorf("%s: %v", in, got)
		}
	}
}
