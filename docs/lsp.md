# Language server

```shell
nginx-config-validator lsp --policy policy.yml [--context BLOCK] [--conf-root DIR]
```

`lsp` is a language server that speaks the Language Server Protocol over stdin and stdout. It checks each file when the editor opens, changes or saves it, and publishes the findings as diagnostics: a `refuse` finding as an error and a `warn` finding as a warning, with the rule ID as the code and the rule's docs page as its link.

- `--context` and `--conf-root` mean what they mean for `check`, and apply to every file. `--conf-root` defaults to each file's directory.
- An open file is checked with the editor's text, saved or not, and so are the files it includes that are open in the editor. Everything else is read from disk.
- Only the contents of open files come from the editor. Symlinks are resolved on disk, so `paths.check: resolve` works as it does for `check`. An include glob only matches files that exist on disk.
- A finding in an included file is published on that file. When several open files include the same file, it shows the findings of all of them, and closing one removes only its findings.
- An error that stops the check, such as a parse error, is published on the file and line it names, when it starts with `FILE:LINE:` or ends with `at FILE:LINE` or `at FILE`. Otherwise it is published on the first line of the file that was checked.
- At most 1000 diagnostics are published for one file. A last diagnostic says how many more findings were left out.
- The editor sends the whole text on each change. A change to part of the text cannot be applied: the server logs it, and checks the file as saved on disk until the editor sends the whole text again.
- Files are checked one at a time, in the background. When a file changes while its check runs, that check is stopped and only the latest text is checked.
- A notification that cannot be read is logged to the editor and dropped.
- The server exits with code 0 on `exit` after `shutdown`, and with code 1 on `exit` without `shutdown`.

For example, in Neovim:

```lua
vim.lsp.start({
  name = "nginx-config-validator",
  cmd = { "nginx-config-validator", "lsp", "--policy", "/etc/nginx/policy.yml", "--context", "server" },
  root_dir = "/etc/nginx",
})
```
