# Nix Flake Usage

## Run

```bash
nix run github:jondkinney/cathop

# With params
nix run github:jondkinney/cathop -- --help

```

## Home-manager module

Add input:

```nix
inputs = {
    cathop.url = "github:jondkinney/cathop";
}
```

Optional: once a [cachix cache](https://app.cachix.org/cache/cathop) is set up
for this fork, add it as a binary cache for faster package installs.

```nix
nixConfig = {
    extra-substituters = [
        "https://cathop.cachix.org/"
    ];
    extra-trusted-public-keys = [
        # TODO: add the public key for the `cathop` cachix cache once it
        # exists, e.g. "cathop.cachix.org-1:<public-key>"
    ];
};
```

Enable cathop:

``` nix
{
  inputs,
  ...
}: {
  # Add the Home Manager module
  imports = [inputs.cathop.homeManagerModules.default];

  programs.cathop = {
    enable = true;
    # systemd = false;
    # package = inputs.cathop.packages.${pkgs.stdenv.hostPlatform.system}.default
    # Optional configuration in nix syntax, see config.toml for available options
    # settings = { };
    };
  };
}

```
