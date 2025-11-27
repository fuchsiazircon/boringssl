// Copyright (c) 2025 The BoringSSL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build ignore

// extract_types parses the BoringSSL public includes and outputs names of
// unnamespaced types.

package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"strings"

	tree_sitter "github.com/tree-sitter/go-tree-sitter"
	tree_sitter_cpp "github.com/tree-sitter/tree-sitter-cpp/bindings/go"
)

// # 24 "include/openssl/base.h" 2

type walker struct {
	code   []byte
	tree   *tree_sitter.Tree
	root   *tree_sitter.Node
	cursor *tree_sitter.TreeCursor
}

func newWalker(p *tree_sitter.Parser, code []byte) *walker {
	t := p.Parse(code, nil)
	return &walker{
		code:   code,
		tree:   t,
		root:   t.RootNode(),
		cursor: t.Walk(),
	}
}

func (w *walker) Close() {
	w.cursor.Close()
	w.tree.Close()
}

type walkerStaticData struct {
	inBoringSSL bool
}

type walkerData struct {
	*walkerStaticData
	depth     int
	fieldName string
	namespace []string
}

func (d *walkerData) prefix() string {
	return fmt.Sprintf("%*v[%s] .%s ", d.depth, "", strings.Join(d.namespace, "::"), d.fieldName)
}

var (
	enterBoringSSLRE = regexp.MustCompile(`# \d+ "[^/"][^"]*" ?\d*`)
	leaveBoringSSLRE = regexp.MustCompile(`# \d+ "/[^"]*" ?\d*`)
)

func isInBoringSSL(text string, wasIn bool) bool {
	if enterBoringSSLRE.MatchString(text) {
		return true
	} else if leaveBoringSSLRE.MatchString(text) {
		return false
	}
	return wasIn
}

func (w *walker) collectIdentifier(data walkerData, tag string, namespace []string, name string) {
	if !data.inBoringSSL {
		return
	}
	fq := append(append([]string(nil), namespace...), name)
	fmt.Printf("%s %s;\n", tag, strings.Join(fq, "::"))
}

func (w *walker) visit(n *tree_sitter.Node, data walkerData) error {
	from, to := n.ByteRange()
	nodeCode := w.code[from:to]
	longNode := len(nodeCode) > 80 || bytes.Contains(nodeCode, []byte("\n"))

	// Update "data".
	data.depth++

	if data.inBoringSSL {
		var text string
		if !longNode {
			text = ": " + string(nodeCode)
		}
		log.Printf("%s%v%s", data.prefix(), n.Kind(), text)
	}

	switch n.Kind() {
	case "namespace_definition":
		nsid := n.ChildByFieldName("name")
		if nsid == nil {
			return fmt.Errorf("no namespace name")
		}
		data.namespace = append(append([]string(nil), data.namespace...), nsid.Utf8Text(w.code))
	case "preproc_call":
		data.inBoringSSL = isInBoringSSL(n.Utf8Text(w.code), data.inBoringSSL)
	case "class_specifier":
		name := n.ChildByFieldName("name")
		if name == nil {
			return fmt.Errorf("no class name")
		}
		w.collectIdentifier(data, "class", data.namespace, name.Utf8Text(w.code))
	case "enum_specifier":
		name := n.ChildByFieldName("name")
		if name == nil {
			return fmt.Errorf("no enum name")
		}
		w.collectIdentifier(data, "enum", data.namespace, name.Utf8Text(w.code))
	case "struct_specifier":
		name := n.ChildByFieldName("name")
		if name == nil {
			return fmt.Errorf("no struct name")
		}
		w.collectIdentifier(data, "struct", data.namespace, name.Utf8Text(w.code))
	case "union_specifier":
		name := n.ChildByFieldName("name")
		if name == nil {
			return fmt.Errorf("no union name")
		}
		w.collectIdentifier(data, "union", data.namespace, name.Utf8Text(w.code))
	}

	for i, child := range n.Children(w.cursor) {
		data.fieldName = n.FieldNameForChild(uint32(i))
		w.visit(&child, data)
	}

	return nil
}

func (w *walker) walk() error {
	return w.visit(w.root, walkerData{walkerStaticData: &walkerStaticData{}})
}

func Main() error {
	code, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}

	// log.Printf("%s\n", code)

	parser := tree_sitter.NewParser()
	defer parser.Close()

	parser.SetLanguage(tree_sitter.NewLanguage(tree_sitter_cpp.Language()))

	w := newWalker(parser, code)
	defer w.Close()

	w.walk()

	return nil
}

func main() {
	flag.Parse()
	err := Main()
	if err != nil {
		log.Panicf("error returned from Main: %v", err)
	}
}
