# Language server

```shell
nginx-config-validator lsp --policy policy.yml [--context BLOCK] [--conf-root DIR]
```

`lsp` is a language server that speaks the Language Server Protocol over stdin and stdout. It checks each file when the editor opens, changes or saves it, and publishes the findings as diagnostics: a `refuse` finding as an error and a `warn` finding as a warning, with the rule ID as the code and the rule's docs page as its link.

- `--context` and `--conf-root` mean what they mean for `check`, and apply to every file. `--conf-root` defaults to each file's directory.
- An open file is checked with the editor's text, saved or not, and so are the files it includes that are open in the editor. Everything else is read from disk.
- Only the contents of open files come from the editor. Symlinks are resolved on disk, so `paths.check: resolve` works as it does for `check`. An include glob only matches files that exist on disk.
- A finding in an included file is published on that file. An error that stops the check, such as a parse error, is published on the line it names, or on the first line of the file that was checked.
- The editor sends the whole text on each change.

For example, in Neovim:

```lua
vim.lsp.start({
  name = "nginx-config-validator",
  cmd = { "nginx-config-validator", "lsp", "--policy", "/etc/nginx/policy.yml", "--context", "server" },
  root_dir = "/etc/nginx",
})
```
