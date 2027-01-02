package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseAddedVariables(t *testing.T) {
	source := `
static ngx_str_t  ngx_http_invalid_referer_name = ngx_string("invalid_referer");
static ngx_str_t  ngx_http_userid_reset = ngx_string("uid_reset");
static ngx_str_t  ngx_http_other = ngx_string("other");

static ngx_int_t
ngx_http_referer_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var;

    var = ngx_http_add_variable(cf, &ngx_http_invalid_referer_name,
                                NGX_HTTP_VAR_CHANGEABLE);
    var = ngx_http_add_variable(cf, &ngx_http_userid_reset,
                                NGX_HTTP_VAR_CHANGEABLE|NGX_HTTP_VAR_NOCACHEABLE);
    var = ngx_http_add_variable(cf, &value[1], NGX_HTTP_VAR_CHANGEABLE);
    var = ngx_http_add_variable(cf, &v->name, v->flags);
    /* var = ngx_http_add_variable(cf, &ngx_http_other, 0); */
    return NGX_OK;
}
`
	want := []variable{
		{Name: "invalid_referer", Module: "http_referer", Changeable: true},
		{Name: "uid_reset", Module: "http_referer", Changeable: true},
	}
	if got := parseAddedVariables(source, "http_referer"); !reflect.DeepEqual(got, want) {
		t.Errorf("parseAddedVariables = %+v, want %+v", got, want)
	}
}

func TestReadNginxReadsAddedVariables(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "src", "http", "modules", "ngx_http_referer_module.c")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	source := "static ngx_str_t  ngx_http_invalid_referer_name = ngx_string(\"invalid_referer\");\n" +
		"var = ngx_http_add_variable(cf, &ngx_http_invalid_referer_name, NGX_HTTP_VAR_CHANGEABLE);\n"
	if err := os.WriteFile(file, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x"},
		{"-c", "tag.gpgsign=false", "tag", "release-1.18.0"},
	} {
		if _, err := git(dir, args...); err != nil {
			t.Fatal(err)
		}
	}
	_, variables, _, err := readNginx(dir, "1.18.0")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range variables {
		if v.Name == "invalid_referer" && v.Module == "http_referer" && v.Changeable {
			found = true
		}
	}
	if !found {
		t.Errorf("readNginx did not read invalid_referer: %+v", variables)
	}
}

func TestReadModuleSkipsTestSources(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	command := func(name string) string {
		return "static ngx_command_t  ngx_x_commands[] = {\n    { ngx_string(\"" + name + "\"),\n      NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,\n      ngx_conf_set_flag_slot,\n      NGX_HTTP_LOC_CONF_OFFSET,\n      0,\n      NULL },\n    ngx_null_command\n};\n"
	}
	files := map[string]string{
		"src/ngx_http_x_module.c":                command("x_real"),
		"t/data/fake-shm-module/ngx_http_fake.c": command("x_fake_t"),
		"test/ngx_http_fake.c":                   command("x_fake_test"),
		"src/tests/ngx_http_fake.c":              command("x_fake_tests"),
		"contest/ngx_http_contest_module.c":      command("x_contest"),
		"src/t.c":                                command("x_t_file"),
	}
	for name, source := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x"},
	} {
		if _, err := git(dir, args...); err != nil {
			t.Fatal(err)
		}
	}
	table := map[string]*entry{}
	if _, err := readModule(table, "x", dir); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, e := range table {
		names[e.Name] = true
	}
	want := map[string]bool{"x_real": true, "x_contest": true, "x_t_file": true}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("readModule read %v, want %v", names, want)
	}
}
