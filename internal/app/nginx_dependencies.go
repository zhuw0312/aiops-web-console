package app

import "strings"

var nginxDependencyPackages = []string{
	"gcc", "gcc-c++", "make", "jemalloc", "jemalloc-devel", "openssl", "openssl-devel",
	"perl", "perl-devel", "perl-ExtUtils-Embed", "lrzsz",
}

// Keep the package family consistent across Nginx preflight, dependency
// installation and Tengine builds. EL10 uses PCRE2 and zlib-ng compatibility.
func nginxBuildLibraryPackagesScript() string {
	return `nginx_el_major=$(rpm --eval '%{?rhel}' 2>/dev/null || true)
case "$nginx_el_major" in
  ''|*[!0-9]*)
    nginx_el_major=$(awk -F= '
      $1 == "ID" { gsub(/["\047]/, "", $2); distro = $2 }
      $1 == "VERSION_ID" { gsub(/["\047]/, "", $2); split($2, version, ".") }
      END { if (distro ~ /^(rocky|rhel|almalinux|centos|ol)$/) print version[1] }
    ' /etc/os-release 2>/dev/null || true)
    ;;
esac
nginx_pcre_packages=(pcre pcre-devel)
nginx_zlib_devel=zlib-devel
if [[ "$nginx_el_major" =~ ^[0-9]+$ ]] && [ "$nginx_el_major" -ge 10 ]; then
  nginx_pcre_packages=(pcre2 pcre2-devel)
  nginx_zlib_devel=zlib-ng-compat-devel
fi
`
}

func nginxDependencyCheckScript() string {
	return `if command -v rpm >/dev/null 2>&1; then
  ` + nginxBuildLibraryPackagesScript() + `for dependency in ` + strings.Join(nginxDependencyPackages, " ") + ` "${nginx_pcre_packages[@]}" "$nginx_zlib_devel"; do
    if rpm -q "$dependency" >/dev/null 2>&1; then
      printf '[ok] rpm package: %s\n' "$dependency"
    else
      printf '[miss] rpm package: %s (run Install Nginx dependencies)\n' "$dependency"
    fi
  done
else
  echo '[warn] RPM dependency inspection unavailable on this host'
fi
`
}

func nginxDependencyInstallScript() string {
	return `set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo '[error] dependency installation requires root' >&2; exit 1; fi
if ! command -v rpm >/dev/null 2>&1; then echo '[error] dependency installation requires an RPM-based host' >&2; exit 1; fi
` + nginxBuildLibraryPackagesScript() + `missing_packages=()
for dependency in ` + strings.Join(nginxDependencyPackages, " ") + ` "${nginx_pcre_packages[@]}" "$nginx_zlib_devel"; do
  if ! rpm -q "$dependency" >/dev/null 2>&1; then missing_packages+=("$dependency"); fi
done
if [ "${#missing_packages[@]}" -eq 0 ]; then
  echo '[ok] all Nginx build dependencies are already installed'
  exit 0
fi
if command -v dnf >/dev/null 2>&1; then
  package_manager=dnf
elif command -v yum >/dev/null 2>&1; then
  package_manager=yum
else
  echo '[error] neither dnf nor yum is available' >&2
  exit 1
fi
if [ "${#missing_packages[@]}" -gt 0 ]; then
  if [ "$package_manager" = dnf ] && ! rpm -q epel-release >/dev/null 2>&1; then
    echo '[install] configuring the EPEL repository for Nginx dependencies'
    if ! dnf install epel-release -y; then
      echo '[error] unable to install epel-release; check repositories for this OS version above' >&2
      exit 1
    fi
  fi
  printf '[install] missing packages: %s\n' "${missing_packages[*]}"
  if ! "$package_manager" install -y "${missing_packages[@]}"; then
    echo '[error] dependency installation failed; inspect the package manager output above' >&2
    exit 1
  fi
  for dependency in "${missing_packages[@]}"; do
    if ! rpm -q "$dependency" >/dev/null 2>&1; then
      printf '[error] dependency still missing after installation: %s\n' "$dependency" >&2
      exit 1
    fi
  done
fi
echo '[ok] Nginx dependencies installed and verified'
`
}
