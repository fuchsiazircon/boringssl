// Copyright (c) 2024, Google Inc.
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
//
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
// SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
// OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
// CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

package subprocess

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// The following structures reflect the JSON of ACVP LMS tests. See
// https://pages.nist.gov/ACVP/draft-celi-acvp-lms.html

type lmsTestVectorSet struct {
	Mode   string         `json:"mode"`
	Groups []lmsTestGroup `json:"testGroups"`
}

type lmsTestGroup struct {
	ID        uint64 `json:"tgId"`
	Type      string `json:"testType"`
	Mode      string `json:"lmsMode"`
	PublicKey string `json:"publicKey"`
	Tests     []struct {
		ID        uint64 `json:"tcId"`
		Message   string `json:"message"`
		Signature string `json:"signature"`
	} `json:"tests"`
}

type lmsTestGroupResponse struct {
	ID    uint64            `json:"tgId"`
	Tests []lmsTestResponse `json:"tests"`
}

type lmsTestResponse struct {
	ID     uint64 `json:"tcId"`
	Passed *bool  `json:"testPassed,omitempty"` // using pointer so value is not omitted when it is false
}

// hashPrimitive implements an ACVP algorithm by making requests to the
// subprocess to hash strings.
type lmsPrimitive struct {
	// algo is the ACVP name for this algorithm and also the command name
	// given to the subprocess.
	algo  string
	modes map[string]bool // supported LMS modes
}

func (l *lmsPrimitive) Process(vectorSet []byte, m Transactable) (any, error) {
	var parsed lmsTestVectorSet
	if err := json.Unmarshal(vectorSet, &parsed); err != nil {
		return nil, err
	}

	var ret []lmsTestGroupResponse
	// See
	// https://pages.nist.gov/ACVP/draft-celi-acvp-lms.html
	// for details about the tests.
	for _, group := range parsed.Groups {
		group := group

		if _, ok := l.modes[group.Mode]; !ok {
			return nil, fmt.Errorf("mode %q in test group %d not supported", group.Mode, group.ID)
		}
		pubkey, err := hex.DecodeString(group.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decode key hex in test group %d", group.ID)
		}
		response := lmsTestGroupResponse{
			ID: group.ID,
		}

		for _, test := range group.Tests {
			test := test

			var testResp lmsTestResponse
			testResp.ID = test.ID

			switch parsed.Mode {
			case "sigVer":
				msg, err := hex.DecodeString(test.Message)
				if err != nil {
					return nil, fmt.Errorf("failed to decode message hex in test case %d/%d: %s", group.ID, test.ID, err)
				}
				sig, err := hex.DecodeString(test.Signature)
				if err != nil {
					return nil, fmt.Errorf("failed to decode signature hex in test case %d/%d: %s", group.ID, test.ID, err)
				}

				m.TransactAsync(l.algo+"/"+"sigVer", 1, [][]byte{[]byte(group.Mode), pubkey, msg, sig}, func(result [][]byte) error {
					// result[0] should be a single byte: zero if false, one if true
					switch {
					case bytes.Equal(result[0], []byte{00}):
						f := false
						testResp.Passed = &f
					case bytes.Equal(result[0], []byte{01}):
						t := true
						testResp.Passed = &t
					default:
						return fmt.Errorf("signature verification returned unexpected result: %q", result[0])
					}
					response.Tests = append(response.Tests, testResp)
					return nil
				})

			default:
				return nil, fmt.Errorf("invalid mode %q in LMS vector set", parsed.Mode)
			}
		}

		m.Barrier(func() {
			ret = append(ret, response)
		})
	}

	if err := m.Flush(); err != nil {
		return nil, err
	}

	return ret, nil
}
