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

var (
	keepGoing    = flag.Bool("keep_going", false, "continue even after errors")
	dumpTree     = flag.Bool("dump_tree", false, "dump syntax tree while processing")
	dumpFullTree = flag.Bool("dump_full_tree", false, "dump syntax tree while processing including system headers")
)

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
	seen        map[string]string
}

type walkerData struct {
	*walkerStaticData
	depth      int
	fieldName  string
	namespace  []string
	linkage    string
	inTypedef  bool
	suppressed bool
	inline     bool
	static     bool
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

func (w *walker) identifierFromDeclarator(n *tree_sitter.Node) (*tree_sitter.Node, bool, error) {
	switch n.Kind() {
	case "array_declarator", "function_declarator", "init_declarator", "pointer_declarator":
		declarator := n.ChildByFieldName("declarator")
		if declarator == nil {
			return nil, false, fmt.Errorf("declarator of type %v without sub-declarator: %s", n.Kind(), n.Utf8Text(w.code))
		}
		node, isFunc, err := w.identifierFromDeclarator(declarator)
		switch n.Kind() {
		case "function_declarator":
			isFunc = true
		}
		return node, isFunc, err
	case "parenthesized_declarator":
		if n.ChildCount() != 3 {
			return nil, false, fmt.Errorf("unsupported parenthesized declarator with %d children: %s", n.ChildCount(), n.Utf8Text(w.code))
		}
		if n.Child(0).Kind() != "(" {
			return nil, false, fmt.Errorf("unsupported parenthesized declarator that does not start with an opening parenthesis: %s", n.Utf8Text(w.code))
		}
		if n.Child(2).Kind() != ")" {
			return nil, false, fmt.Errorf("unsupported parenthesized declarator that does not end with a closing parenthesis: %s", n.Utf8Text(w.code))
		}
		node, _, err := w.identifierFromDeclarator(n.Child(1))
		return node, false, err
	case "identifier", "type_identifier":
		return n, false, nil
	default:
		return nil, false, fmt.Errorf("unsupported declarator of type %v: %s", n.Kind(), n.Utf8Text(w.code))
	}
}

func (w *walker) stringFromLiteral(n *tree_sitter.Node) (string, error) {
	if n.ChildCount() != 3 {
		return "", fmt.Errorf("unsupported string literal with %d children: %s", n.ChildCount(), n.Utf8Text(w.code))
	}
	if n.Child(0).Kind() != "\"" {
		return "", fmt.Errorf("unsupported string literal that does not start with a quote: %s", n.Utf8Text(w.code))
	}
	if n.Child(2).Kind() != "\"" {
		return "", fmt.Errorf("unsupported string literal that does not start with a quote: %s", n.Utf8Text(w.code))
	}
	return n.Child(1).Utf8Text(w.code), nil
}

func (w *walker) updateStorageClass(data *walkerData, n *tree_sitter.Node) error {
	for _, c := range n.Children(w.cursor) {
		if c.Kind() == "storage_class_specifier" {
			for _, s := range c.Children(w.cursor) {
				switch s.Kind() {
				case "inline":
					data.inline = true
				case "static":
					data.static = true
				case "extern":
					data.static = false
				default:
					return fmt.Errorf("unsupported storage class: %s", s.Kind())
				}
			}
		}
	}
	return nil
}

type namespacing int

const (
	alwaysGlobal namespacing = iota
	globalIfC
	alwaysNamespaced
)

type linking int

const (
	neverLinked linking = iota
	respectsLinkage
)

func (w *walker) collectIdentifier(data walkerData, tag string, namespacing namespacing, linking linking, name string) error {
	if !data.inBoringSSL {
		return nil
	}
	fqn := strings.Join(append(append([]string(nil), data.namespace...), name), "::")

	var linkage string
	switch linking {
	case neverLinked:
		linkage = ""
	case respectsLinkage:
		if !data.inline && !data.static {
			linkage = fmt.Sprintf("extern %q ", data.linkage)
		} else {
			linkage = ""
		}
	}

	var identifier string
	switch namespacing {
	case alwaysGlobal:
		identifier = name
	case globalIfC:
		if data.linkage != "C" {
			identifier = fqn
		} else {
			identifier = name
		}
	case alwaysNamespaced:
		identifier = fqn
	}

	declaration := fmt.Sprintf("%s%s %s", linkage, tag, identifier)
	key := identifier
	seen, found := data.seen[key]
	if found {
		if seen != declaration {
			if strings.HasPrefix(seen, "class ") {
				// Likely just a deduction guide.
				return nil
			}
			return fmt.Errorf("duplicate distinct definition of %v: %q and %q", key, seen, declaration)
		}
		return nil
	}
	data.seen[key] = declaration
	fmt.Printf("%s;\n", declaration)
	return nil
}

func (w *walker) visit(data walkerData, n *tree_sitter.Node) (err error) {
	from, to := n.ByteRange()
	nodeCode := w.code[from:to]
	longNode := len(nodeCode) > 100 || bytes.Contains(nodeCode, []byte("\n"))

	if (*dumpTree && data.inBoringSSL) || *dumpFullTree {
		var maybeColon string
		var maybeNodeCode []byte
		if !longNode {
			maybeColon, maybeNodeCode = ": ", nodeCode
		}
		log.Printf("%*s[%s] .%s %s%s%s",
			data.depth, "",
			strings.Join(data.namespace, "::"),
			data.fieldName,
			n.Kind(),
			maybeColon,
			maybeNodeCode)
	}

	defer func() {
		for i, child := range n.Children(w.cursor) {
			data.fieldName = n.FieldNameForChild(uint32(i))
			if visitErr := w.visit(data, &child); visitErr != nil {
				if err == nil {
					err = visitErr
				}
				if *keepGoing {
					log.Printf("ERROR: %v", visitErr)
					continue
				}
				break
			}
		}
	}()

	// Update "data".
	data.depth++

	switch n.Kind() {
	case "preproc_call":
		data.inBoringSSL = isInBoringSSL(n.Utf8Text(w.code), data.inBoringSSL)
		data.suppressed = true // Parsed it enugh.
	case "translation_unit":
		// Proceed along.
	default:
		if !data.inBoringSSL {
			// Don't even fully parse the system headers.
			return err
		}
	}

	if data.suppressed {
		return // Just dump.
	}

	switch n.Kind() {
	case "alias_declaration":
		name := n.ChildByFieldName("name")
		if name == nil {
			if data.inTypedef {
				break // Anonymous enum is OK as part of a typedef, just ignore.
			}
			return fmt.Errorf("no enum name: %s", nodeCode)
		}
		if err := w.collectIdentifier(data, "using", alwaysNamespaced, neverLinked, name.Utf8Text(w.code)); err != nil {
			return err
		}
	case "class_specifier":
		data.suppressed = true // Ignore methods etc. inside.
		name := n.ChildByFieldName("name")
		if name == nil {
			return fmt.Errorf("no class name: %s", nodeCode)
		}
		if err := w.collectIdentifier(data, "class", alwaysNamespaced, neverLinked, name.Utf8Text(w.code)); err != nil {
			return err
		}
	case "compound_statement":
		data.suppressed = true // No need to look inside.
	case "declaration":
		if err := w.updateStorageClass(&data, n); err != nil {
			return fmt.Errorf("unsupported storage class: %v", err)
		}
		declarator := n.ChildByFieldName("declarator")
		if declarator == nil {
			return fmt.Errorf("no declarator: %s", nodeCode)
		}
		name, isFunc, err := w.identifierFromDeclarator(declarator)
		if err != nil {
			return fmt.Errorf("could not identify name of declaration: %v", err)
		}
		tag := "var"
		if isFunc {
			tag = "function"
		}
		if err := w.collectIdentifier(data, tag, globalIfC, respectsLinkage, name.Utf8Text(w.code)); err != nil {
			return err
		}
	case "enum_specifier":
		name := n.ChildByFieldName("name")
		if name == nil {
			break // Anonymous enum is OK.
		}
		if err := w.collectIdentifier(data, "enum", alwaysNamespaced, neverLinked, name.Utf8Text(w.code)); err != nil {
			return err
		}
	case "enumerator":
		name := n.ChildByFieldName("name")
		if name == nil {
			return fmt.Errorf("no enumerator name: %s", nodeCode)
		}
		if err := w.collectIdentifier(data, "enumerator", alwaysNamespaced, neverLinked, name.Utf8Text(w.code)); err != nil {
			return err
		}
	case "function_definition":
		if err := w.updateStorageClass(&data, n); err != nil {
			return fmt.Errorf("unsupported storage class: %v", err)
		}
		declarator := n.ChildByFieldName("declarator")
		if declarator == nil {
			return fmt.Errorf("no declarator: %s", nodeCode)
		}
		name, _, err := w.identifierFromDeclarator(declarator)
		if err != nil {
			return fmt.Errorf("could not identify name of declaration: %v", err)
		}
		if err := w.collectIdentifier(data, "function", globalIfC, respectsLinkage, name.Utf8Text(w.code)); err != nil {
			return err
		}
	case "linkage_specification":
		value := n.ChildByFieldName("value")
		if value == nil {
			break // Regular "extern". Ignore as it basically does nothing.
		}
		language, err := w.stringFromLiteral(value)
		if err != nil {
			return fmt.Errorf("could not parse extern string literal: %v", err)
		}
		switch language {
		case "C", "C++":
			data.linkage = language
		default:
			return fmt.Errorf("unexpected extern %q: %s", value.Utf8Text(w.code))
		}
	case "namespace_definition":
		nsid := n.ChildByFieldName("name")
		if nsid == nil {
			data.namespace = append(append([]string(nil), data.namespace...), "<anonymous>")
		} else {
			data.namespace = append(append([]string(nil), data.namespace...), nsid.Utf8Text(w.code))
		}
	case "struct_specifier":
		data.suppressed = true // Ignore methods etc. inside.
		name := n.ChildByFieldName("name")
		if name == nil {
			if data.inTypedef {
				break // Anonymous struct is OK as part of a typedef, just ignore.
			}
			return fmt.Errorf("no struct name: %s", nodeCode)
		}
		if err := w.collectIdentifier(data, "struct", alwaysNamespaced, neverLinked, name.Utf8Text(w.code)); err != nil {
			return err
		}
	case "union_specifier":
		data.suppressed = true // Ignore methods etc. inside.
		name := n.ChildByFieldName("name")
		if name == nil {
			if data.inTypedef {
				break // Anonymous union is OK as part of a typedef, just ignore.
			}
			return fmt.Errorf("no union name: %s", nodeCode)
		}
		if err := w.collectIdentifier(data, "union", alwaysNamespaced, neverLinked, name.Utf8Text(w.code)); err != nil {
			return err
		}
	case "type_definition":
		data.inTypedef = true
		declarator := n.ChildByFieldName("declarator")
		if declarator == nil {
			return fmt.Errorf("no declarator: %s", nodeCode)
		}
		name, _, err := w.identifierFromDeclarator(declarator)
		if err != nil {
			return fmt.Errorf("could not identify name of typedef: %v", err)
		}
		if err := w.collectIdentifier(data, "typedef", alwaysNamespaced, neverLinked, name.Utf8Text(w.code)); err != nil {
			return err
		}
	case
		// Stuff that needs no handling but must be recursed into.
		"declaration_list",
		"enumerator_list",
		"field_declaration_list",
		"optional_parameter_declaration",
		"optional_type_parameter_declaration",
		"parameter_declaration",
		"template_argument_list",
		"template_declaration",
		"template_parameter_list",
		"template_type",
		"translation_unit",
		"type_descriptor",
		"type_parameter_declaration":
		// Nothing to do.
	case
		// Keywords.
		"class",
		"enum",
		"extern",
		"namespace",
		"struct",
		"template",
		"typedef",
		"typename",
		"using",
		// Special characters.
		",",
		":",
		";",
		"<",
		">",
		"{",
		"}",
		"=",
		// Handled as part of other stuff.
		"array_declarator",
		"function_declarator",
		"identifier",
		"init_declarator",
		"namespace_identifier",
		"parenthesized_declarator",
		"placeholder_type_specifier",
		"pointer_declarator",
		"primitive_type",
		"qualified_identifier",
		"sized_type_specifier",
		"storage_class_specifier",
		"string_literal",
		"type_identifier",
		"type_qualifier",
		// Doesn't matter.
		"access_specifier",
		"attribute_specifier",
		"delete_method_clause",
		"expression_statement",
		"number_literal",
		"preproc_include",
		// Handled above.
		"preproc_call":
		data.suppressed = true // No need to look inside.
	default:
		return fmt.Errorf("no handling for node kind %q", n.Kind())
	}

	return err
}

func (w *walker) walk() error {
	return w.visit(walkerData{
		walkerStaticData: &walkerStaticData{
			seen: map[string]string{},
		},
		linkage: "C++",
	}, w.root)
}

func Main() error {
	code, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}

	parser := tree_sitter.NewParser()
	defer parser.Close()

	parser.SetLanguage(tree_sitter.NewLanguage(tree_sitter_cpp.Language()))

	w := newWalker(parser, code)
	defer w.Close()

	return w.walk()
}

func main() {
	flag.Parse()
	err := Main()
	if err != nil {
		log.Panicf("error returned from Main: %v", err)
	}
}
