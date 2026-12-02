import argparse
import getpass
import sys

from . import __version__, checks, config, db, security


def create_admin(username: str) -> int:
    db.init()
    password = getpass.getpass("Parola (en az 12 karakter): ")
    if password != getpass.getpass("Parola (tekrar): "):
        print("Parolalar eşleşmiyor.", file=sys.stderr)
        return 1
    try:
        pw_hash = security.hash_password(password)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    with db.session() as conn:
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?) "
            "ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash",
            (username, pw_hash),
        )
    print(f"Kullanıcı '{username}' hazır.")
    return 0


def run_audit(as_json: bool, fail_on: str | None) -> int:
    result = checks.run_all()

    if as_json:
        print(checks.dumps(result))
    else:
        print(f"Score: {result['score']}/100 | Grade: {result['grade']}")

        findings = result.get("findings", [])
        if not findings:
            print("No findings.")
        else:
            for finding in findings:
                print(
                    f"[{finding['severity'].upper()}] "
                    f"{finding['title']}"
                )

    if fail_on:
        severity_order = {
            "high": 0,
            "medium": 1,
            "low": 2,
            "info": 3,
            "ok": 4,
        }
        threshold = severity_order[fail_on]

        if any(
            severity_order.get(f["severity"], 99) <= threshold
            for f in result.get("findings", [])
        ):
            return 1

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="nexguard")
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"nexguard {__version__}",
    )

    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("run", help="Paneli başlat")
    sub.add_parser(
        "sensor",
        help="Paket algılayıcıyı başlat (CAP_NET_RAW gerekir)",
    )
    sub.add_parser(
        "tcptuzak",
        help="Çok portlu TCP tuzağını başlat "
        "(1024 altı portlar CAP_NET_BIND_SERVICE ister)",
    )

    adm = sub.add_parser(
        "create-admin",
        help="Yönetici oluştur / parolasını sıfırla",
    )
    adm.add_argument("username")

    audit = sub.add_parser(
        "audit",
        help="Run read-only security audit",
    )
    audit.add_argument(
        "--json",
        action="store_true",
        help="Print results as JSON",
    )
    audit.add_argument(
        "--fail-on",
        choices=["high", "medium"],
        help="Return exit code 1 when findings meet this severity",
    )

    args = parser.parse_args()

    if args.cmd == "create-admin":
        return create_admin(args.username)

    if args.cmd == "audit":
        return run_audit(args.json, args.fail_on)

    if args.cmd == "tcptuzak":
        from . import tcptuzak
        return tcptuzak.run()

    if args.cmd == "sensor":
        from . import sensor
        return sensor.run()

    import uvicorn
    from .app import create_app

    uvicorn.run(
        create_app(),
        host=config.HOST,
        port=config.PORT,
        proxy_headers=False,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
