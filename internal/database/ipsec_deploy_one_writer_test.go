package database

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestIPSecDeployRecord_OneWriter holds the invariant the deploy_rev guard
// depends on: ipsec_tunnels.deploy_json is written ONLY by
// transitionIPSecDeploy, which bumps deploy_rev in the same UPDATE. A second
// writer that forgot the bump would let a stale guarded write succeed over a
// newer record — exactly the lost update the revision exists to prevent.
//
// It parses every non-test Go file under internal/ and cmd/ (go/parser, so a
// comment or a different spelling of the same call cannot fool it) and fails
// on:
//   - any string literal containing "deploy_json" outside transitionIPSecDeploy
//     (map keys, .Update("deploy_json", …), raw SQL, "deploy_json = ?");
//   - any composite-literal key DeployJSON: (a struct Updates/Create carrying
//     a record);
//   - any .Save( in internal/database whose argument is, or may be, an
//     IPSecTunnel (Save writes every column, deploy_json included).
func TestIPSecDeployRecord_OneWriter(t *testing.T) {
	_, here, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file")
	}
	root := filepath.Join(filepath.Dir(here), "..", "..")
	var problems []string
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			problems = append(problems, ipsecOneWriterProblems(t, path, filepath.ToSlash(rel))...)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func ipsecOneWriterProblems(t *testing.T, path, rel string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	var problems []string
	for _, decl := range f.Decls {
		fn, isFunc := decl.(*ast.FuncDecl)
		name := ""
		if isFunc {
			name = fn.Name.Name
		}
		allowed := rel == "internal/database/ipsec.go" && name == "transitionIPSecDeploy"
		// The discovery merge moves its CALLER'S snapshot to the record it
		// wrote (adopt); that is an in-memory copy, not a write.
		mayAssignSnapshot := rel == "internal/api/handlers/handlers_ipsec.go" && name == "ipsecMergeDiscovery"
		types := map[string]string{}
		if isFunc {
			types = ipsecDeclaredTypes(fset, fn)
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				// Both spellings GORM accepts: the column and the field name.
				if x.Kind == token.STRING && (strings.Contains(x.Value, "deploy_json") || strings.Contains(x.Value, "DeployJSON")) && !allowed {
					problems = append(problems, rel+":"+strconv.Itoa(fset.Position(x.Pos()).Line)+": names deploy_json outside transitionIPSecDeploy — every write of the deploy record must go through it (it bumps deploy_rev)")
				}
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok && id.Name == "DeployJSON" {
					problems = append(problems, rel+":"+strconv.Itoa(fset.Position(x.Pos()).Line)+": sets DeployJSON in a composite literal — write the record through transitionIPSecDeploy")
				}
			case *ast.AssignStmt:
				for _, lhs := range x.Lhs {
					if se, ok := lhs.(*ast.SelectorExpr); ok && se.Sel.Name == "DeployJSON" && !allowed && !mayAssignSnapshot {
						problems = append(problems, rel+":"+strconv.Itoa(fset.Position(x.Pos()).Line)+": assigns .DeployJSON — a struct Save/Updates would then write the record without bumping deploy_rev; write it through transitionIPSecDeploy")
					}
				}
			case *ast.CallExpr:
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok || len(x.Args) != 1 {
					return true
				}
				switch sel.Sel.Name {
				case "Save":
					// Save writes every column. Anywhere in the scanned tree
					// (handlers save through db.Gorm() too), an argument of
					// unknown type is treated as possibly a tunnel.
					if typ := ipsecArgType(fset, x.Args[0], types); typ == "" || strings.Contains(typ, "IPSecTunnel") {
						problems = append(problems, rel+":"+strconv.Itoa(fset.Position(x.Pos()).Line)+": .Save( of a value that is (or may be) an IPSecTunnel — Save writes deploy_json without bumping deploy_rev")
					}
				case "Updates", "UpdateColumns":
					// A STRUCT argument writes its non-zero fields, DeployJSON
					// included; a map names its columns (checked above).
					if typ := ipsecArgType(fset, x.Args[0], types); strings.Contains(typ, "IPSecTunnel") {
						problems = append(problems, rel+":"+strconv.Itoa(fset.Position(x.Pos()).Line)+": ."+sel.Sel.Name+"( of an IPSecTunnel struct can write deploy_json without bumping deploy_rev")
					}
				}
			}
			return true
		})
	}
	return problems
}

// TestVPNTombstones_WrittenOnlyInTheDeployTransition extends the one-writer
// rule to the VPN tombstones: they are exactly as durable as the rolled_back
// they describe only because they are written inside transitionIPSecDeploy's
// transaction. So writeIPSecTombstonesTx may be called only from
// transitionIPSecDeploy, and a VPNTunnelTombstone may be built only inside
// writeIPSecTombstonesTx (purge and retention delete by table/model, which is
// not a write of a tombstone).
func TestVPNTombstones_WrittenOnlyInTheDeployTransition(t *testing.T) {
	_, here, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file")
	}
	root := filepath.Join(filepath.Dir(here), "..", "..")
	calls := 0
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			fset := token.NewFileSet()
			f, perr := parser.ParseFile(fset, path, nil, 0)
			if perr != nil {
				t.Fatalf("parse %s: %v", rel, perr)
			}
			for _, decl := range f.Decls {
				fn, isFunc := decl.(*ast.FuncDecl)
				name := ""
				if isFunc {
					name = fn.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.CallExpr:
						if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "writeIPSecTombstonesTx" {
							calls++
							if rel != "internal/database/ipsec.go" || name != "transitionIPSecDeploy" {
								t.Errorf("%s:%d: writeIPSecTombstonesTx called outside transitionIPSecDeploy — a tombstone must commit with its rolled_back", rel, fset.Position(x.Pos()).Line)
							}
						}
					case *ast.CompositeLit:
						if sel, ok := x.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "VPNTunnelTombstone" && len(x.Elts) > 0 {
							if rel != "internal/database/vpn_evidence.go" || name != "writeIPSecTombstonesTx" {
								t.Errorf("%s:%d: builds a VPNTunnelTombstone outside writeIPSecTombstonesTx", rel, fset.Position(x.Pos()).Line)
							}
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Errorf("writeIPSecTombstonesTx has %d call sites, want exactly 1 (transitionIPSecDeploy)", calls)
	}
}

// ipsecDeclaredTypes maps the parameters and locals of fn to their declared
// type text (var x T, x := T{…}, x := &T{…}).
func ipsecDeclaredTypes(fset *token.FileSet, fn *ast.FuncDecl) map[string]string {
	out := map[string]string{}
	add := func(names []*ast.Ident, typ ast.Expr) {
		for _, n := range names {
			out[n.Name] = exprText(fset, typ)
		}
	}
	if fn.Recv != nil {
		for _, f := range fn.Recv.List {
			add(f.Names, f.Type)
		}
	}
	for _, f := range fn.Type.Params.List {
		add(f.Names, f.Type)
	}
	ast.Inspect(fn, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			if x.Type != nil {
				add(x.Names, x.Type)
			}
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || i >= len(x.Rhs) {
					continue
				}
				rhs := x.Rhs[i]
				if u, ok := rhs.(*ast.UnaryExpr); ok && u.Op == token.AND {
					rhs = u.X
				}
				if cl, ok := rhs.(*ast.CompositeLit); ok && cl.Type != nil {
					out[id.Name] = exprText(fset, cl.Type)
				}
			}
		}
		return true
	})
	return out
}

// ipsecArgType is the visible type of a Save argument, or "" when unknown.
func ipsecArgType(fset *token.FileSet, arg ast.Expr, types map[string]string) string {
	if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.AND {
		arg = u.X
	}
	switch x := arg.(type) {
	case *ast.CompositeLit:
		if x.Type != nil {
			return exprText(fset, x.Type)
		}
	case *ast.Ident:
		return types[x.Name]
	case *ast.IndexExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			return types[id.Name]
		}
	}
	return ""
}

func exprText(fset *token.FileSet, e ast.Expr) string {
	var b strings.Builder
	_ = printer.Fprint(&b, fset, e)
	return b.String()
}
