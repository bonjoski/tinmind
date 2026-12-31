package ux

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestFixForwardError_DefaultsToolInJSONAndText(t *testing.T) {
	fe := &FixForwardError{
		Code:     "TEST_CODE",
		Summary:  "boom",
		ExitCode: ExitGeneralErr,
	}
	var jsonBuf bytes.Buffer
	if err := fe.Render(&jsonBuf, true, false); err != nil {
		t.Fatalf("Render json: %v", err)
	}
	var decoded FixForwardError
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if decoded.Tool != "tinmind" {
		t.Fatalf("expected default tool 'tinmind' in JSON, got %q", decoded.Tool)
	}

	var textBuf bytes.Buffer
	if err := fe.Render(&textBuf, false, false); err != nil {
		t.Fatalf("Render text: %v", err)
	}
	if !bytes.Contains(textBuf.Bytes(), []byte("tinmind:")) {
		t.Fatalf("expected default tool 'tinmind' in text, got %q", textBuf.String())
	}
}
