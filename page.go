package main

import (
	"embed"
	"html/template"
	"log"
	"net/http"
)

//go:embed web/page.html
var webFS embed.FS

var pageTmpl = template.Must(template.ParseFS(webFS, "web/page.html"))

type loginData struct{ Err string }

func renderLogin(w http.ResponseWriter, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTmpl.ExecuteTemplate(w, "login", loginData{Err: errMsg}); err != nil {
		log.Printf("render login: %v", err)
	}
}

func renderIndex(w http.ResponseWriter, data indexData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTmpl.ExecuteTemplate(w, "dash", data); err != nil {
		log.Printf("render dash: %v", err)
	}
}
