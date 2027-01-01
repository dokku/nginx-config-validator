package directives

import (
	"strings"
)

// picker chooses argument kinds from argument values
type picker func(args []string, entry *KindEntry) []Kind

var pickers = map[string]picker{
	"if":           pickIf,
	"return":       pickReturn,
	"rewrite":      pickRewrite,
	"error_page":   pickErrorPage,
	"try_files":    pickTryFiles,
	"location":     pickLocation,
	"param":        pickParam,
	"certificate":  pickCertificate,
	"log":          pickLog,
	"off-or":       pickOffOr,
	"named-or":     pickNamedOr,
	"echo-flags":   pickEchoFlags,
	"echo-args":    pickEchoArgs,
	"echo-exec":    pickEchoExec,
	"referers":     pickReferers,
	"import":       pickImport,
	"tilde-regex":  pickTildeRegex,
	"conf-command": pickConfCommand,
	"store":        pickStore,
	"last-time":    pickLastTime,
	"server-name":  pickServerName,
}

// ArgValues returns the argument values rules check: for if, the condition without its parentheses, one value per
// argument, so the result lines up with ArgKinds
func ArgValues(name string, args []string) []string {
	values := append([]string{}, args...)
	if name != "if" || len(values) == 0 {
		return values
	}
	values[0] = strings.TrimPrefix(values[0], "(")
	last := len(values) - 1
	values[last] = strings.TrimSuffix(values[last], ")")
	return values
}

// isRedirectURL returns whether a value sends the client to another URL
func isRedirectURL(value string) bool {
	for _, prefix := range []string{"http://", "https://", "$scheme"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

// pickIf handles if: file tests take a file path, regex matches take a capturing regex
// (ngx_http_rewrite_module.c: ngx_http_rewrite_if_condition)
func pickIf(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindLiteral, len(args))
	values := ArgValues("if", args)
	for i := 0; i < len(values); i++ {
		switch values[i] {
		case "-f", "!-f", "-d", "!-d", "-e", "!-e", "-x", "!-x":
			if i+1 < len(values) {
				kinds[i+1] = KindFilePath
				i++
			}
		case "~", "~*", "!~", "!~*":
			if i+1 < len(values) {
				kinds[i+1] = KindRegexCaptures
				i++
			}
		}
	}
	return kinds
}

// pickReturn handles return: a URL after a redirect code, else text; a lone argument is a URL when it starts with a
// scheme and a code otherwise (ngx_http_rewrite_module.c: ngx_http_rewrite_return)
func pickReturn(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindLiteral, len(args))
	switch len(args) {
	case 1:
		if isRedirectURL(args[0]) {
			kinds[0] = KindRedirectURL
		}
	case 2:
		switch args[0] {
		case "301", "302", "303", "307", "308":
			kinds[1] = KindRedirectURL
		}
	}
	return kinds
}

// pickRewrite handles rewrite: a capturing regex, then a local uri split at its first literal ?, or a URL when it starts with a scheme
// or a redirect or permanent flag follows (ngx_http_rewrite_module.c: ngx_http_rewrite)
func pickRewrite(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindLiteral, len(args))
	if len(args) > 0 {
		kinds[0] = KindRegexCaptures
	}
	if len(args) > 1 {
		kinds[1] = KindURIArgs
		redirect := isRedirectURL(args[1])
		for _, flag := range args[2:] {
			redirect = redirect || flag == "redirect" || flag == "permanent"
		}
		if redirect {
			kinds[1] = KindRedirectURL
		}
	}
	return kinds
}

// lastTarget returns the kind of an error_page or try_files target
func lastTarget(value string) Kind {
	switch {
	case strings.HasPrefix(value, "="):
		return KindLiteral
	case strings.HasPrefix(value, "@"):
		return KindNamedLocation
	}
	return KindURISplit
}

// pickErrorPage handles error_page: codes and an optional =response, then a target. nginx decides at run time from
// the first byte of the evaluated target: / is an internal redirect, @ a named location, anything else a redirect
// to the client. So a target is only a client redirect when it starts with literal text other than / and @, or with
// the $scheme variable itself (ngx_http_special_response.c: ngx_http_send_error_page)
func pickErrorPage(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindLiteral, len(args))
	if len(args) > 1 {
		target := args[len(args)-1]
		kinds[len(args)-1] = lastTarget(target)
		if errorPageRedirect(target) {
			kinds[len(args)-1] = KindRedirectURL
		}
	}
	return kinds
}

// errorPageRedirect returns whether an error_page target always evaluates to something other than / or @ first
func errorPageRedirect(target string) bool {
	switch {
	case target == "" || target[0] == '/' || target[0] == '@' || target[0] == '=':
		return false
	case target[0] != '$':
		return true
	}
	name := target[1:]
	if strings.HasPrefix(name, "{scheme}") {
		return true
	}
	if !strings.HasPrefix(name, "scheme") {
		return false
	}
	rest := name[len("scheme"):]
	return rest == "" || !isVariableNameByte(rest[0])
}

// isVariableNameByte returns whether a byte continues a variable name in nginx's script compiler
func isVariableNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// pickTryFiles handles try_files: uris, then a last target, which is always an internal redirect or a named
// location, never a redirect to the client (ngx_http_try_files_module.c: ngx_http_try_files_handler)
func pickTryFiles(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindURI, len(args))
	if len(args) > 0 {
		kinds[len(args)-1] = lastTarget(args[len(args)-1])
	}
	return kinds
}

// pickLocation handles location: an optional modifier, then a prefix, a regex or a name
// (ngx_http_core_module.c: ngx_http_core_location)
func pickLocation(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindLiteral, len(args))
	switch {
	case len(args) == 1 && strings.HasPrefix(args[0], "@"):
		kinds[0] = KindNamedLocation
	case len(args) == 1 && strings.HasPrefix(args[0], "~*"):
		kinds[0] = KindRegexCaptures
	case len(args) == 1 && strings.HasPrefix(args[0], "~"):
		kinds[0] = KindRegexCaptures
	case len(args) == 1:
		kinds[0] = KindLocationPrefix
	case len(args) == 2 && (args[0] == "~" || args[0] == "~*"):
		kinds[1] = KindRegexCaptures
	case len(args) == 2:
		kinds[1] = KindLocationPrefix
	}
	return kinds
}

// pickParam handles fastcgi_param, uwsgi_param and scgi_param: the backend opens SCRIPT_FILENAME and PATH_TRANSLATED
func pickParam(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindLiteral, len(args))
	if len(args) > 1 && (args[0] == "SCRIPT_FILENAME" || args[0] == "PATH_TRANSLATED") {
		kinds[1] = KindFilePath
	}
	return kinds
}

// pickCertificate handles certificates and keys: data: and engine: values, else a file
// (ngx_event_openssl.c: ngx_ssl_load_certificate, ngx_ssl_cache_fetch)
func pickCertificate(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindFilePath, len(args))
	for i, arg := range args {
		switch {
		case strings.HasPrefix(arg, "data:"):
			kinds[i] = KindCertData
		case strings.HasPrefix(arg, "engine:"):
			kinds[i] = KindEngineKey
		}
	}
	return kinds
}

// pickLog handles access_log and error_log: a target, then the entry's positional kinds
// (ngx_http_log_module.c: ngx_http_log_set_log; ngx_log.c: ngx_log_set_log)
func pickLog(args []string, entry *KindEntry) []Kind {
	if len(args) == 0 {
		return nil
	}
	kinds := append([]Kind{KindLogPath}, entry.positional(args[1:])...)
	switch {
	case args[0] == "off", args[0] == "stderr", strings.HasPrefix(args[0], "syslog:"), strings.HasPrefix(args[0], "memory:"):
		kinds[0] = KindLogTarget
	}
	return kinds
}

// pickOffOr handles directives whose single argument is either off or the entry's positional kind, such as
// add_before_body, auth_request and mirror
func pickOffOr(args []string, entry *KindEntry) []Kind {
	if len(args) == 1 && args[0] == "off" {
		return []Kind{KindLiteral}
	}
	return entry.positional(args)
}

// pickNamedOr handles directives whose first argument is either an @name location or the entry's positional kind,
// such as post_action and echo_exec
func pickNamedOr(args []string, entry *KindEntry) []Kind {
	kinds := entry.positional(args)
	if len(args) > 0 && strings.HasPrefix(args[0], "@") {
		kinds[0] = KindNamedLocation
	}
	return kinds
}

// echoArgs returns the positions of the arguments an echo directive passes on after echo drops its own options, as
// ngx_http_echo_eval_cmd_args does (echo/src/ngx_http_echo_util.c): while no argument has been passed on, a literal
// of two or more characters starting with - is an option and is dropped, and one starting with -- ends the options
// and is dropped too. An argument with a variable or an empty one ends the options and is passed on.
func echoArgs(args []string) []int {
	passed := []int{}
	options := true
	for i, arg := range args {
		if options && arg != "" && !strings.Contains(arg, "$") {
			if len(arg) > 1 && arg[0] == '-' {
				if arg[1] == '-' {
					options = false
				}
				continue
			}
		}
		options = false
		passed = append(passed, i)
	}
	return passed
}

// echoKinds gives the arguments echo passes on the kinds a function picks for them, and the options it drops the
// literal kind
func echoKinds(args []string, pick func(passed []string) []Kind) []Kind {
	kinds := repeat(KindLiteral, len(args))
	positions := echoArgs(args)
	passed := make([]string, len(positions))
	for i, position := range positions {
		passed[i] = args[position]
	}
	for i, kind := range pick(passed) {
		kinds[positions[i]] = kind
	}
	return kinds
}

// pickEchoArgs handles echo_location and echo_location_async: the entry's positional kinds, for the arguments left
// once echo drops its options
func pickEchoArgs(args []string, entry *KindEntry) []Kind {
	return echoKinds(args, func(passed []string) []Kind {
		return entry.positional(passed)
	})
}

// pickEchoExec handles echo_exec: a uri or an @name, then a query, for the arguments left once echo drops its options
func pickEchoExec(args []string, entry *KindEntry) []Kind {
	return echoKinds(args, func(passed []string) []Kind {
		return pickNamedOr(passed, entry)
	})
}

// pickEchoFlags handles echo_subrequest and echo_subrequest_async. Once echo drops its options, the arguments left
// are a method, a uri, then -q QUERY, -b BODY and -f FILE options (echo/src/ngx_http_echo_subrequest.c:
// ngx_http_echo_parse_subrequest_spec). Those options are read after variables are expanded, so an option written with
// a variable can turn out to be -f, and the argument after it is checked as a file.
func pickEchoFlags(args []string, entry *KindEntry) []Kind {
	return echoKinds(args, func(passed []string) []Kind {
		kinds := repeat(KindLiteral, len(passed))
		if len(passed) > 1 {
			kinds[1] = KindURISplit
		}
		for i := 2; i+1 < len(passed); i += 2 {
			switch {
			case passed[i] == "-f" || strings.Contains(passed[i], "$"):
				kinds[i+1] = KindFilePath
			case passed[i] == "-q" || passed[i] == "-b":
			default:
				return kinds
			}
		}
		return kinds
	})
}

// pickReferers handles valid_referers: keywords and host masks, and ~ regexes that set no captures
// (ngx_http_referer_module.c: ngx_http_valid_referers)
func pickReferers(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindLiteral, len(args))
	for i, arg := range args {
		if strings.HasPrefix(arg, "~") {
			kinds[i] = KindRegex
		}
	}
	return kinds
}

// pickImport handles js_import and js_preload_object: FILE, or NAME from FILE (njs/nginx/ngx_js.c: ngx_js_import,
// ngx_js_preload_object)
func pickImport(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindLiteral, len(args))
	if len(args) > 0 {
		kinds[len(args)-1] = KindFilePath
	}
	return kinds
}

// pickTildeRegex handles proxy_redirect and proxy_cookie_*: the first argument is a capturing regex when it starts
// with ~, else text; later arguments take the entry's positional kinds (ngx_http_proxy_module.c:
// ngx_http_proxy_redirect, ngx_http_proxy_cookie_domain, ngx_http_proxy_cookie_path, ngx_http_proxy_cookie_flags)
func pickTildeRegex(args []string, entry *KindEntry) []Kind {
	if len(args) == 1 {
		return []Kind{KindLiteral}
	}
	kinds := entry.positional(args)
	if len(args) > 0 {
		kinds[0] = KindLiteral
		if strings.HasPrefix(args[0], "~") {
			kinds[0] = KindRegexCaptures
		}
	}
	return kinds
}

// confCommandsWithoutFiles are the OpenSSL SSL_CONF commands whose value is not a file or directory, in lower case;
// every other command's value is checked as a file path (ngx_event_openssl.c: ngx_ssl_conf_commands). nginx sets
// SSL_CONF_FLAG_FILE, so OpenSSL matches command names without regard to case.
var confCommandsWithoutFiles = map[string]bool{
	"cipherstring": true, "ciphersuites": true, "options": true, "minprotocol": true, "maxprotocol": true,
	"protocol": true, "curves": true, "groups": true, "signaturealgorithms": true, "clientsignaturealgorithms": true,
	"ecdhparameters": true, "numtickets": true, "recordpadding": true, "verifymode": true,
}

// pickConfCommand handles ssl_conf_command and its upstream forms: a command name, then a value that OpenSSL opens
// when the command takes a file
func pickConfCommand(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindLiteral, len(args))
	if len(args) > 1 && !confCommandsWithoutFiles[strings.ToLower(args[0])] {
		kinds[1] = KindFilePath
	}
	return kinds
}

// pickStore handles *_store: on, off, or a path nginx saves responses under (ngx_http_proxy_module.c:
// ngx_http_proxy_store)
func pickStore(args []string, entry *KindEntry) []Kind {
	if len(args) == 1 && (args[0] == "on" || args[0] == "off") {
		return []Kind{KindLiteral}
	}
	return repeat(KindFilePath, len(args))
}

// pickLastTime handles *_cache_valid: status codes, then a time (ngx_http_file_cache.c:
// ngx_http_file_cache_valid_set_slot)
func pickLastTime(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindLiteral, len(args))
	if len(args) > 0 {
		kinds[len(args)-1] = KindTime
	}
	return kinds
}

// pickServerName handles server_name: host names, and ~ regexes that set captures for the server
// (ngx_http_core_module.c: ngx_http_core_server_name)
func pickServerName(args []string, entry *KindEntry) []Kind {
	kinds := repeat(KindHostName, len(args))
	for i, arg := range args {
		if strings.HasPrefix(arg, "~") {
			kinds[i] = KindRegexCaptures
		}
	}
	return kinds
}
