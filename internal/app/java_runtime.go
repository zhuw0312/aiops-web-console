package app

import "fmt"

// Java selection runs on the managed host; systemd reads the selected home
// independently of the deploying shell's inherited environment.
func javaRuntimeCheck(fallback string, minimum int) string {
	return fmt.Sprintf(`java_compatible() {
  local home="$1" version major
  [ -x "$home/bin/java" ] || return 1
  version=$("$home/bin/java" -version 2>&1) || return 1
  major=$(printf '%%s\n' "$version" | sed -nE 's/.*version "(1\.)?([0-9]+).*/\2/p' | head -n 1)
  [ -n "$major" ] && [ "$major" -ge %d ]
}
selected_java_home=""
for java_candidate in "${JAVA_HOME:-}" %s; do
  if java_compatible "$java_candidate"; then selected_java_home="$java_candidate"; break; fi
done
if [ -z "$selected_java_home" ] && command -v java >/dev/null 2>&1; then
  java_binary=$(readlink -f "$(command -v java)")
  java_candidate=$(dirname "$(dirname "$java_binary")")
  if java_compatible "$java_candidate"; then selected_java_home="$java_candidate"; fi
fi
`, minimum, shellQuote(fallback))
}

func javaServiceEnvironment(service string) string {
	return fmt.Sprintf(`if ! java_compatible "$selected_java_home"; then
  echo '[error] no compatible Java runtime is available' >&2
  exit 1
fi
case "$selected_java_home" in
  *[!a-zA-Z0-9_./+-]*) echo '[error] unsupported JAVA_HOME path' >&2; exit 1 ;;
esac
export JAVA_HOME="$selected_java_home"
export PATH="$JAVA_HOME/bin:$PATH"
install -d -m 0755 /etc/sysconfig
java_env=$(mktemp /etc/sysconfig/.aiops-java.XXXXXX)
printf 'JAVA_HOME=%%s\nPATH=%%s/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n' "$JAVA_HOME" "$JAVA_HOME" > "$java_env"
chmod 0644 "$java_env"
mv -f "$java_env" /etc/sysconfig/aiops-%s-java
`, service)
}

// javaLoginEnvironment publishes the selected ZooKeeper runtime for future
// login shells, while preserving an independently configured working JAVA_HOME.
// Call only after javaServiceEnvironment has validated and exported JAVA_HOME.
func javaLoginEnvironment(profileDir string) string {
	return fmt.Sprintf(`java_profile_dir=%s
install -d -m 0755 "$java_profile_dir"
java_profile=$(mktemp "$java_profile_dir/.aiops-zookeeper-java.XXXXXX")
{
  printf 'aiops_zk_java_home=%%s\n' "$JAVA_HOME"
  cat <<'AIOPS_ZK_JAVA_PROFILE'
if [ ! -x "${JAVA_HOME:-}/bin/java" ] || [ -z "${JAVA_HOME:-}" ]; then
  JAVA_HOME="$aiops_zk_java_home"
fi
export JAVA_HOME
case ":${PATH:-}:" in
  *":$JAVA_HOME/bin:"*) ;;
  *) PATH="$JAVA_HOME/bin${PATH:+:$PATH}" ;;
esac
export PATH
unset aiops_zk_java_home
AIOPS_ZK_JAVA_PROFILE
} > "$java_profile"
chmod 0644 "$java_profile"
mv -fT -- "$java_profile" "$java_profile_dir/aiops-zookeeper-java.sh"
`, shellQuote(profileDir))
}
