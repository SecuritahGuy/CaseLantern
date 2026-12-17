package replay

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SecuritahGuy/caselantern/internal/advisory"
)

func processNGINX(path string, pack advisory.Pack, start, end time.Time, capRecords int) (Result, error) {
	if start.After(end) || capRecords < 0 {
		return Result{}, ErrLog
	}
	info, err := os.Lstat(path)
	if err != nil {
		return Result{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return Result{}, ErrLog
	}
	f, err := os.Open(path)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return Result{}, err
	}
	if !os.SameFile(info, opened) {
		return Result{}, ErrLog
	}

	hash := sha256.New()
	input := &limitedHashReader{r: io.TeeReader(f, hash), remaining: MaxLogBytes + 1}
	br := bufio.NewReaderSize(input, 64<<10)
	res := Result{Format: "nginx.jsonl", Records: []Record{}, CheckHits: map[string]int{}, Counters: map[string]int{}}
	matcher := NewMatcher(pack)
	var lineNo int
	var bytesRead int64
	for {
		line, tooLong, n, readErr := readLine(br, MaxLineBytes)
		bytesRead += int64(n)
		if bytesRead > MaxLogBytes {
			return Result{}, ErrLog
		}
		if readErr != nil && readErr != io.EOF {
			return Result{}, readErr
		}
		if n == 0 && readErr == io.EOF {
			break
		}
		lineNo++
		if tooLong {
			res.Malformed++
			res.Counters["oversized_lines"]++
			if readErr == io.EOF {
				break
			}
			continue
		}
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			res.Malformed++
			res.Counters["empty_lines"]++
			if readErr == io.EOF {
				break
			}
			continue
		}
		if !utf8.ValidString(line) {
			res.Malformed++
			res.Counters["invalid_json"]++
			if readErr == io.EOF {
				break
			}
			continue
		}
		record, issue := decodeNGINXRecord(line)
		if issue != "" {
			res.Malformed++
			res.Counters[issue]++
			if readErr == io.EOF {
				break
			}
			continue
		}
		if !record.hasTime {
			if record.invalidTime {
				res.InvalidTime++
				res.Counters["invalid_time_iso8601"]++
			} else {
				res.InvalidLayout++
				res.Counters["missing_or_invalid_time"]++
			}
			if readErr == io.EOF {
				break
			}
			continue
		}
		badLayout := !record.hasIPField || record.badIPType || record.invalidIP || record.badUAType
		if badLayout {
			res.InvalidLayout++
		}
		if !record.hasIPField {
			res.Counters["missing_remote_addr"]++
		}
		if record.badIPType {
			res.Counters["invalid_remote_addr_type"]++
		}
		if record.invalidIP {
			res.Counters["invalid_remote_addr"]++
		}
		if record.badUAType {
			res.Counters["invalid_user_agent_type"]++
		}
		if record.when.Before(start) || record.when.After(end) {
			res.Outside++
			if readErr == io.EOF {
				break
			}
			continue
		}
		res.InWindow++
		ip := netip.Addr{}
		if record.ip.IsValid() {
			ip = record.ip
			res.IPPresent++
		} else {
			res.Counters["rows_without_valid_client_ip"]++
		}
		if record.ua != "" {
			res.UAPresent++
		} else {
			res.Counters["rows_without_user_agent"]++
		}
		checks := matcher.Match(ip, record.ua)
		if len(checks) > 0 {
			res.TotalMatches++
			res.TotalHits += len(checks)
			for _, id := range checks {
				res.CheckHits[id]++
			}
			if len(res.Records) < capRecords {
				res.Records = append(res.Records, Record{Line: lineNo, Time: record.when.UTC(), Checks: checks})
			}
		}
		if readErr == io.EOF {
			break
		}
	}
	if bytesRead > MaxLogBytes {
		return Result{}, ErrLog
	}
	if _, err = io.Copy(io.Discard, input); err != nil {
		return Result{}, err
	}
	if input.exceeded {
		return Result{}, ErrLog
	}
	res.Digest = hex.EncodeToString(hash.Sum(nil))
	return res, nil
}

type nginxRecord struct {
	when        time.Time
	hasTime     bool
	invalidTime bool
	ip          netip.Addr
	hasIPField  bool
	badIPType   bool
	invalidIP   bool
	ua          string
	badUAType   bool
}

func decodeNGINXRecord(line string) (nginxRecord, string) {
	decoder := json.NewDecoder(bytes.NewBufferString(line))
	decoder.UseNumber()
	value, duplicate, err := decodeJSONValue(decoder)
	if duplicate {
		return nginxRecord{}, "duplicate_json_keys"
	}
	if err != nil {
		return nginxRecord{}, "invalid_json"
	}
	var extra any
	err = decoder.Decode(&extra)
	if err == nil {
		return nginxRecord{}, "trailing_json_values"
	}
	if !errors.Is(err, io.EOF) {
		return nginxRecord{}, "invalid_json"
	}
	fields, ok := value.(map[string]any)
	if !ok {
		return nginxRecord{}, "invalid_json"
	}
	var record nginxRecord
	if raw, exists := fields["time_iso8601"]; exists {
		if text, ok := raw.(string); ok && text != "" {
			if t, e := time.Parse(time.RFC3339Nano, text); e == nil {
				record.when = t.UTC()
				record.hasTime = true
			} else {
				record.invalidTime = true
			}
		}
	}
	if raw, exists := fields["remote_addr"]; exists {
		if raw == nil {
			record.hasIPField = false
		} else if text, ok := raw.(string); ok {
			record.hasIPField = true
			if text != "" && text != "-" {
				if ip, e := netip.ParseAddr(text); e == nil {
					record.ip = ip.Unmap()
				} else {
					record.invalidIP = true
				}
			}
		} else {
			record.badIPType = true
		}
	}
	if raw, exists := fields["http_user_agent"]; exists {
		if raw == nil { /* JSON null represents an unavailable user-agent observation. */
		} else if text, ok := raw.(string); ok {
			if text != "" && text != "-" {
				record.ua = text
			}
		} else {
			record.badUAType = true
		}
	}
	return record, ""
}

func decodeJSONValue(decoder *json.Decoder) (any, bool, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, false, err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return token, false, nil
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for decoder.More() {
			keyToken, e := decoder.Token()
			if e != nil {
				return nil, false, e
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, false, errors.New("invalid object key")
			}
			if _, exists := object[key]; exists {
				return nil, true, nil
			}
			value, duplicate, e := decodeJSONValue(decoder)
			if e != nil || duplicate {
				return nil, duplicate, e
			}
			object[key] = value
		}
		end, e := decoder.Token()
		if e != nil || end != json.Delim('}') {
			return nil, false, errors.New("invalid object")
		}
		return object, false, nil
	case '[':
		array := []any{}
		for decoder.More() {
			value, duplicate, e := decodeJSONValue(decoder)
			if e != nil || duplicate {
				return nil, duplicate, e
			}
			array = append(array, value)
		}
		end, e := decoder.Token()
		if e != nil || end != json.Delim(']') {
			return nil, false, errors.New("invalid array")
		}
		return array, false, nil
	default:
		return nil, false, errors.New("unexpected delimiter")
	}
}
