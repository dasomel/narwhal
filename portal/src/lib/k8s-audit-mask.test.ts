import { describe, expect, it } from "vitest"
import { parseK8sAuditEvent } from "./k8s-audit-event"
import { AUDIT_MASK, maskRequestURI } from "./k8s-audit-mask"

const SECRET = "s3cr3t-CANARY"
const exec = "/api/v1/namespaces/dev/pods/db/exec"
/** Encoded as the API server records it: `url.Values`, a space as `+`. */
const uri = (...args: string[]) => `${exec}?${args.map((a) => `command=${new URLSearchParams({ a }).toString().slice(2)}`).join("&")}&container=db&stdout=true`
const shown = (u: string) => new URLSearchParams(u.slice(u.indexOf("?"))).getAll("command")

describe("maskRequestURI", () => {
  it.each([
    [["mysql", `--password=${SECRET}`], ["mysql", `--password=${AUDIT_MASK}`]],
    [["mysql", `--PassWord=${SECRET} two words`], ["mysql", `--PassWord=${AUDIT_MASK}`]],
    [["login", "--password", SECRET, "--user", "bob"], ["login", "--password", AUDIT_MASK, "--user", "bob"]],
    [["cli", `--token=${SECRET}`], ["cli", `--token=${AUDIT_MASK}`]],
    [["env", `PGPASSWD=${SECRET}`, "psql"], ["env", `PGPASSWD=${AUDIT_MASK}`, "psql"]],
    [["env", `MYSQL_PWD=${SECRET}`], ["env", `MYSQL_PWD=${AUDIT_MASK}`]],
    [["env", `AWS_SECRET_ACCESS_KEY=${SECRET}`], ["env", `AWS_SECRET_ACCESS_KEY=${AUDIT_MASK}`]],
    [["cli", "--api-key", SECRET], ["cli", "--api-key", AUDIT_MASK]],
    [["cli", `api_key=${SECRET}`], ["cli", `api_key=${AUDIT_MASK}`]],
    [["kubectl", "create", "secret", "generic", "x", `--from-literal=password=${SECRET}`], ["kubectl", "create", "secret", "generic", "x", `--from-literal=password=${AUDIT_MASK}`]],
    [["curl", "-H", `Authorization: Bearer ${SECRET}`, "http://x"], ["curl", "-H", `Authorization: Bearer ${AUDIT_MASK}`, "http://x"]],
    [["curl", "-H", `authorization:${SECRET}`], ["curl", "-H", `authorization:${AUDIT_MASK}`]],
    [["curl", "-H", "Authorization:", "Bearer", SECRET, "-v"], ["curl", "-H", "Authorization:", "Bearer", AUDIT_MASK, "-v"]],
    [["curl", "-H", "Authorization: Basic", SECRET], ["curl", "-H", "Authorization: Basic", AUDIT_MASK]],
    [["curl", "-H", `X-Vault-Token: ${SECRET}`], ["curl", "-H", `X-Vault-Token: ${AUDIT_MASK}`]],
    [["cli", "password=", SECRET], ["cli", "password=", AUDIT_MASK]],
    [["sh", "-c", `curl -H 'Authorization: Bearer ${SECRET}' http://x`], ["sh", "-c", `curl -H 'Authorization: Bearer ${AUDIT_MASK}' http://x`]],
    [["sh", "-c", `PASSWORD=${SECRET} psql; echo done`], ["sh", "-c", `PASSWORD=${AUDIT_MASK} psql; echo done`]],
    [["sh", "-c", `vault login --token ${SECRET} && ls`], ["sh", "-c", `vault login --token ${AUDIT_MASK} && ls`]],
    [["sh", "-c", `mysql --password="${SECRET} x" -e 'select 1'`], ["sh", "-c", `mysql --password="${AUDIT_MASK}" -e 'select 1'`]],
    [["curl", "-d", `{"client_secret": "${SECRET}", "n": 1}`], ["curl", "-d", `{"client_secret": "${AUDIT_MASK}", "n": 1}`]],
    [["curl", `http://x/y?access_token=${SECRET}&a=1`], ["curl", `http://x/y?access_token=${AUDIT_MASK}&a=1`]],
    // NAME=value as a whole argument is masked to its end.
    [["env", `PASSWORD=ab;${SECRET}`, "psql"], ["env", `PASSWORD=${AUDIT_MASK}`, "psql"]],
    [["docker", "run", "-e", `PASSWORD=ab&${SECRET}`, "img"], ["docker", "run", "-e", `PASSWORD=${AUDIT_MASK}`, "img"]],
    [["env", `PASSWORD=ab'${SECRET}`], ["env", `PASSWORD=${AUDIT_MASK}`]],
    [["x", `--env=DB_PASSWORD='ab' ${SECRET}`], ["x", `--env=DB_PASSWORD=${AUDIT_MASK}`]],
    // Escaped quotes, plain and in JSON inside a script.
    [["curl", "-d", `{"password":"a\\"${SECRET}","u":"bob"}`], ["curl", "-d", `{"password":"${AUDIT_MASK}","u":"bob"}`]],
    [["sh", "-c", `curl -d "{\\"password\\":\\"${SECRET}\\",\\"u\\":1}"`], ["sh", "-c", `curl -d "{\\"password\\":\\"${AUDIT_MASK}\\",\\"u\\":1}"`]],
    [["sh", "-c", `echo "{\\"token\\":\\"a\\\\\\"${SECRET}\\"}" ok`], ["sh", "-c", `echo "{\\"token\\":\\"${AUDIT_MASK}\\"}" ok`]],
    [["cli", "--password", "=", SECRET, "-v"], ["cli", "--password", "=", AUDIT_MASK, "-v"]],
    [["cli", `password[]=${SECRET}`], ["cli", `password[]=${AUDIT_MASK}`]],
    [["sh", "-c", `cli password[0]=${SECRET} -v`], ["sh", "-c", `cli password[0]=${AUDIT_MASK} -v`]],
    // A value in a script, or a header, does not take the next command with it.
    [["sh", "-c", `--token=${SECRET}\nrm -rf /data`], ["sh", "-c", `--token=${AUDIT_MASK}\nrm -rf /data`]],
    [["x", `--token=${SECRET}\nrm -rf /data`], ["x", `--token=${AUDIT_MASK}`]],
    [["sh", "-c", `: Authorization: ${SECRET}; rm -rf /data`], ["sh", "-c", `: Authorization: ${AUDIT_MASK}; rm -rf /data`]],
    [["curl", "-H", `Authorization: AWS4-HMAC-SHA256 SignedHeaders=host;x-amz-date, Signature=${SECRET}`], ["curl", "-H", `Authorization: ${AUDIT_MASK}`]],
  ])("masks the value in %j", (args, expected) => {
    const r = maskRequestURI(uri(...args))
    expect(r.masked).toBe(true)
    expect(shown(r.uri)).toEqual(expected)
    expect(r.uri).not.toContain("CANARY")
    expect(r.uri).toContain("&container=db&stdout=true")
  })

  it.each([
    ["a proxy query", `/api/v1/namespaces/a/services/b/proxy/login?user=bob&password=${SECRET}`, `/api/v1/namespaces/a/services/b/proxy/login?user=bob&password=${AUDIT_MASK}`],
    ["an encoded name", `/p?api%5Fkey=${SECRET}`, `/p?api%5Fkey=${AUDIT_MASK}`],
    ["an encoded command key", `${exec}?c%6Fmmand=--password&command=${SECRET}`, `${exec}?c%6Fmmand=--password&command=${AUDIT_MASK}`],
    ["encoding inside the name", `${exec}?command=--pass%77ord%3d${SECRET}`, `${exec}?command=--pass%77ord%3d${AUDIT_MASK}`],
    ["other parameters between", `${exec}?command=--token&container=c&command=${SECRET}`, `${exec}?command=--token&container=c&command=${AUDIT_MASK}`],
    ["a broken escape before", `${exec}?command=%zz%&command=--token=${SECRET}%e0%`, `${exec}?command=%zz%&command=--token=${AUDIT_MASK}`],
  ])("handles %s", (_n, input, expected) => {
    expect(maskRequestURI(input)).toEqual({ uri: expected, masked: true })
  })

  it.each([
    [["kubectl", "get", "secrets", "-o", "yaml"]],
    [["kubectl", "get", "secret", "my-secret"]],
    [["kubectl", "describe", "pod", "token-review"]],
    [["cat", "/var/run/secrets/kubernetes.io/serviceaccount/token"]],
    [["kubectl", "create", "token", "builder"]],
    [["cli", "--token-ttl=24h", "--secret-name=tls", "--password-stdin"]],
    [["cli", "--password", "--user", "bob"]],
    [["mysql", "-p", "db"]],
    [["sh", "-c", "echo $PWD; ls"]],
    [["env", "PWD=/home/a"]],
    [["env", "PASSWORD_FILE=/run/x;y", "TOKEN_TTL=1h&x"]],
    [["curl", "-d", `{"token_type":"a\\"b"}`]],
    [["sh", "-c", `echo "{\\"secretName\\":\\"tls\\"}"`]],
    [["test", "a", "=", "b"]],
    [["cli", "items[0]=x", "password_policy[0]=strict"]],
    [["sh", "-c", "ls; rm -rf /data\nauthorization_mode=1"]],
  ])("leaves %j as recorded", (args) => {
    const input = uri(...args)
    expect(maskRequestURI(input)).toEqual({ uri: input, masked: false })
  })

  it.each([
    "/api/v1/pods?labelSelector=token%3Dabc",
    "/api/v1/secrets?fieldSelector=metadata.token%3Dabc&watch=true",
    "/p?items%5B%5D=a",
  ])("does not mask selectors or unrelated keys in %s", (input) => {
    expect(maskRequestURI(input)).toEqual({ uri: input, masked: false })
  })

  it("masks a query key with an index, and still masks next to a selector", () => {
    expect(maskRequestURI(`/p?labelSelector=token%3Da&password%5B%5D=${SECRET}`)).toEqual({ uri: `/p?labelSelector=token%3Da&password%5B%5D=${AUDIT_MASK}`, masked: true })
  })

  it.each(["/api/v1/secrets", "/api/v1/namespaces/a/secrets/token", "/x?watch=true&fieldSelector=metadata.name%3Dsecrets", "/x?%=%&=&a", ""])("leaves %j alone", (input) => {
    expect(maskRequestURI(input)).toEqual({ uri: input, masked: false })
  })

  // Every leak that was fixed (#1163, #1164). A later change must not reopen one.
  const pem = "-----BEGIN PRIVATE KEY-----\nMIIE-CANARY-1\nCANARY-2==\n-----END PRIVATE KEY-----\n"
  it.each<[string, string[]]>([
    ["; in an assignment", ["env", "PASSWORD=ab;CANARY"]],
    ["& after -e", ["docker", "run", "-e", "PASSWORD=ab&CANARY"]],
    ["a quote in an assignment", ["env", "PASSWORD=ab'CANARY"]],
    ["an escaped quote in JSON", ["curl", "-d", `{"password":"a\\"CANARY"}`]],
    ["escaped JSON in a script", ["sh", "-c", `curl -d "{\\"password\\":\\"CANARY\\"}"`]],
    ["= as its own argument", ["cli", "--password", "=", "CANARY"]],
    ["an empty index", ["cli", "password[]=CANARY"]],
    ["a numbered index", ["cli", "password[0]=CANARY"]],
    ["PEM in --private-key=", ["cli", `--private-key=${pem}`]],
    ["PEM in PRIVATE_KEY=", ["env", `PRIVATE_KEY=${pem}`]],
    ["PEM in --from-literal", ["kubectl", "create", "secret", "generic", "x", `--from-literal=private_key=${pem}`]],
    ["PEM after --private-key", ["cli", "--private-key", pem]],
    ["PEM after --private-key-file", ["cli", "--private-key-file", pem]],
    ["PEM in one argument after a space", ["cli", `--private-key ${pem}`]],
    ["PEM in a script", ["sh", "-c", `cli --private-key ${pem}`]],
    ["PEM after an unlisted name", ["kubectl", "create", "secret", "generic", "x", `--from-literal=tls.key=${pem}`]],
    ["PEM inside a quoted text in a script", ["sh", "-c", `echo '${pem}' > /k`]],
    ["PEM below the first line of YAML", ["x", `a: 1\nprivate_key: |\n${pem}`]],
    ["PEM after a space", ["x", ` ${pem}`]],
    ["PEM with \\n written as text", ["x", "--from-literal=tls.key=-----BEGIN RSA PRIVATE KEY-----\\nCANARY\\n-----END RSA PRIVATE KEY-----"]],
    ["a PGP private key block", ["x", "key: -----BEGIN PGP PRIVATE KEY BLOCK-----\nCANARY\n-----END PGP PRIVATE KEY BLOCK-----"]],
    ["a key without an END line", ["x", "v: -----BEGIN PRIVATE KEY-----\nCANARY"]],
    ["a second key", ["x", `a ${pem.replaceAll("CANARY", "x")} b ${pem}`]],
    ["a secret after assignments", ["env", "A=1 PASSWORD=ab CANARY"]],
    ["a secret after two assignments", ["x", "A=1 B_2=;x TOKEN=ab CANARY"]],
    ["a Python f-string", ["python", "-c", `connect(password=f"CANARY")`]],
    ["a Python rb-string in a script", ["sh", "-c", "x password=rb'CANARY'"]],
    ["a password in su -c", ["su", "-", "postgres", "-c", "PASSWORD=CANARY psql"]],
    ["a second argument of su", ["su", "root", "x", "-c", "PASSWORD=ab;CANARY"]],
    ["su as a searched name", ["find", ".", "-name", "su", "-exec", "--password=ab;CANARY"]],
    ["a script file after bash -o", ["bash", "-o", "pipefail", "run.sh", "-c", "PASSWORD=ab;CANARY"]],
    ["-o of an unknown program", ["x", "-o", "sh", "y", "-c", "PASSWORD=ab;CANARY"]],
    ["find -exec is not a script flag", ["find", ".", "-exec", "--password=ab;CANARY"]],
    ["find -exec after a shell name", ["find", ".", "-name", "sh", "-exec", "--password=ab;CANARY"]],
    ["-c of an unknown program", ["x", "-c", "PASSWORD=ab;CANARY"]],
    ["git -c", ["git", "-c", "credential.password=ab CANARY"]],
    ["a header with a quoted token", ["curl", "-H", `Authorization: Token token="CANARY"`]],
    ["a Digest header", ["curl", "-H", `Authorization: Digest username="a", response="CANARY"`]],
    ["an unknown header scheme", ["curl", "-H", "Authorization: Custom a=b; sig=CANARY"]],
    ["another secret header", ["curl", "-H", "X-Auth-Token: ab CANARY"]],
  ])("does not leak %s", (_n, args) => {
    const r = maskRequestURI(uri(...args))
    expect(r.masked).toBe(true)
    expect(r.uri).not.toContain("CANARY")
  })

  it.each<[string[], string]>([
    [["sh", "-c", "PASSWORD=x; ls /data"], "; ls /data"],
    [["/bin/bash", "-lc", "PASSWORD=x\nls /data"], "\nls /data"],
    [["sh", "-ce", "PASSWORD=x; ls /data"], "; ls /data"],
    [["sh", "-c", "--", "PASSWORD=x; ls /data"], "; ls /data"],
    [["busybox", "sh", "-e", "-c", "-x", "PASSWORD=x && ls /data"], " && ls /data"],
    [["sh", "-c", "Authorization: x; ls /data"], "; ls /data"],
    [["su", "-c", "PASSWORD=x; ls /data"], "; ls /data"],
    [["su", "-l", "postgres", "-c", "PASSWORD=x; ls /data"], "; ls /data"],
    [["/usr/bin/fish", "-c", "PASSWORD=x; ls /data"], "; ls /data"],
    [["bash", "-o", "pipefail", "-c", "PASSWORD=x; ls /data"], "; ls /data"],
    [["bash", "-euo", "pipefail", "-c", "PASSWORD=x; ls /data"], "; ls /data"],
    [["sh", "+x", "-c", "PASSWORD=x; ls /data"], "; ls /data"],
    [["sh", "-c", `cli '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----'; ls /data`], "'; ls /data"],
    [["sh", "-c", "cli --private-key -----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----; ls /data"], "; ls /data"],
    [["sh", "-c", "A=1 PASSWORD=x ls /data"], " ls /data"],
    [["sh", "-c", "echo 'password=b' ; ls /data"], "' ; ls /data"],
  ])("keeps the command after a value visible in the script of %j", (args, rest) => {
    const r = maskRequestURI(uri(...args))
    expect(shown(r.uri).at(-1)).toContain(`${AUDIT_MASK}${rest}`)
  })

  it.each([
    [["cat", "-----BEGIN CERTIFICATE-----\nMIIB"]],
    [["find", ".", "-exec", "ls", ";"]],
    [["git", "-c", "user.name=a b", "log"]],
    [["curl", "-H", "Accept: a; b", "-H", "X-Request-Id: c d"]],
    [["x", "--from-literal=tls.crt=-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"]],
    [["sh", "-c", "echo '-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----' > /k"]],
    [["grep", "PRIVATE KEY-----", "/etc/x"]],
    [["env", "A=1 PASSWORD_FILE=/run/x y"]],
    [["su", "-", "postgres", "-c", "ls"]],
    [["python", "-c", `f"{user}"`]],
  ])("leaves %j as recorded", (args) => {
    const input = uri(...args)
    expect(maskRequestURI(input)).toEqual({ uri: input, masked: false })
  })

  it("stays fast on hostile input of the longest accepted line", () => {
    const n = 1024 * 1024
    const fill = (piece: string) => piece.repeat(Math.ceil(n / piece.length))
    const inputs = ["a", "-", "_", " ", "%", "%2", "token", "token=", "token:'", "--password ", "--token \"", "authorization: bearer ", "secret\"", "password   ", "-token=", "password=\\\"", "password:\"\\", "password:\\\"", "password[", "password[0]", "Authorization: x;", "\\", "-----BEGIN ", "--private-key -----BEGIN ", "-----BEGIN PRIVATE KEY ", "-----END PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----END PRIVATE KEY----- ", "--private-key -----BEGIN PRIVATE KEY-----END PRIVATE KEY----- ", "A=1 ", "A= ", "password=f\"", "password=rb"]
      .map((piece) => `${exec}?command=${fill(piece)}`)
    inputs.push(`${exec}?${fill("command=--password&")}`, `${exec}?${fill("a&")}`, `${exec}?${fill("command=sh&command=-c&command=--&")}`, `${exec}?${fill("command=su&command=-o&command=x&")}`)
    for (const input of inputs) {
      const started = performance.now()
      maskRequestURI(input)
      expect(performance.now() - started, input.slice(0, 80)).toBeLessThan(2000)
    }
  }, 60_000)
})

describe("parseK8sAuditEvent masking (#1156)", () => {
  const event = (requestURI: string) => ({ apiVersion: "audit.k8s.io/v1", kind: "Event", auditID: "a", stage: "ResponseComplete", verb: "get", user: {}, requestURI })
  const parse = (requestURI: string) => {
    const r = parseK8sAuditEvent(event(requestURI))
    if (!r.ok) throw new Error(r.reason)
    return r.record
  }

  it("masks before the record leaves and says so", () => {
    const record = parse(uri("mysql", `--password=${SECRET}`))
    expect(JSON.stringify(record)).not.toContain("CANARY")
    expect(record.maskedFields).toEqual(["requestURI"])
  })

  it("adds no mark when nothing was masked", () => {
    expect(parse(uri("ls", "-l"))).not.toHaveProperty("maskedFields")
  })

  it("masks a value that the length cut shortened, and keeps both marks", () => {
    const record = parse(uri(`--token=${"CANARY".repeat(1000)}`))
    expect(record.requestURI).toBe(`${exec}?command=--token%3D${AUDIT_MASK}`)
    expect(record).toMatchObject({ truncatedFields: ["requestURI"], maskedFields: ["requestURI"] })
  })
})
