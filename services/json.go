package services

import (
	"bytes"
	"encoding/json"
	"errors"
)

// The documents keep fields the standard does not name, so a service can
// add its own (a model catalog, terms, a logo) and a client can read them.

// decodeWithExtra decodes data into known (a pointer to an alias type with
// no methods) and returns every top-level field that encoding known would
// not write back: fields whose name is not in names, and named fields that
// were present but empty (null, "", ...) and that omitempty drops. Keeping
// the latter lets an explicitly empty field such as "docs": "" round-trip;
// encodeWithExtra writes it only while the struct field is still empty.
func decodeWithExtra(data []byte, known any, names ...string) (map[string]json.RawMessage, error) {
	if t := bytes.TrimSpace(data); len(t) == 0 || t[0] != '{' {
		return nil, errors.New("not a JSON object")
	}
	if err := json.Unmarshal(data, known); err != nil {
		return nil, err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(known)
	if err != nil {
		return nil, err
	}
	var emitted map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &emitted); err != nil {
		return nil, err
	}
	for _, n := range names {
		if _, ok := emitted[n]; ok {
			delete(all, n)
		}
	}
	if len(all) == 0 {
		return nil, nil
	}
	return all, nil
}

// encodeWithExtra encodes known and adds extra fields it does not set.
func encodeWithExtra(known any, extra map[string]json.RawMessage) ([]byte, error) {
	data, err := json.Marshal(known)
	if err != nil || len(extra) == 0 {
		return data, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	for k, v := range extra {
		if _, set := fields[k]; !set {
			fields[k] = v
		}
	}
	return json.Marshal(fields)
}

type documentFields Document

// UnmarshalJSON implements json.Unmarshaler.
func (d *Document) UnmarshalJSON(data []byte) error {
	var f documentFields
	extra, err := decodeWithExtra(data, &f, "name", "description", "pricing", "docs", "publishers", "services", "payments")
	if err != nil {
		return err
	}
	*d = Document(f)
	d.Extra = extra
	return nil
}

// MarshalJSON implements json.Marshaler.
func (d Document) MarshalJSON() ([]byte, error) {
	return encodeWithExtra(documentFields(d), d.Extra)
}

type serviceFields Service

// UnmarshalJSON implements json.Unmarshaler.
func (s *Service) UnmarshalJSON(data []byte) error {
	var f serviceFields
	extra, err := decodeWithExtra(data, &f, "type", "endpoint")
	if err != nil {
		return err
	}
	*s = Service(f)
	s.Extra = extra
	return nil
}

// MarshalJSON implements json.Marshaler.
func (s Service) MarshalJSON() ([]byte, error) { return encodeWithExtra(serviceFields(s), s.Extra) }

type paymentFields Payment

// UnmarshalJSON implements json.Unmarshaler.
func (p *Payment) UnmarshalJSON(data []byte) error {
	var f paymentFields
	extra, err := decodeWithExtra(data, &f, "type", "signature", "balance")
	if err != nil {
		return err
	}
	*p = Payment(f)
	p.Extra = extra
	return nil
}

// MarshalJSON implements json.Marshaler.
func (p Payment) MarshalJSON() ([]byte, error) { return encodeWithExtra(paymentFields(p), p.Extra) }
