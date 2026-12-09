package handlers

import (
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

func validEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	return err == nil && s == addr.Address && len(s) <= 254 && !strings.ContainsAny(s, "\r\n")
}

// sendCode submits to the local development mailbox. The mailbox never relays mail.
func sendCode(address, recipient, purpose, code string) error {
	if !validEmail(recipient) {
		return fmt.Errorf("invalid recipient")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Close()
	const sender = "REST-API@example.test"
	if err := client.Mail(sender); err != nil {
		return err
	}
	if err := client.Rcpt(recipient); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "From: %s\r\nTo: %s\r\nSubject: REST-API %s code\r\n\r\nYour code is %s. It expires in two minutes.\r\n", sender, recipient, purpose, code)
	if err != nil {
		return err
	}
	return w.Close()
}
