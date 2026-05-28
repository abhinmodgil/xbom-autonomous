import click
import requests


@click.command()
def main() -> None:
    response = requests.Response()
    click.echo(f"sample-python-target:{response.status_code}")


if __name__ == "__main__":
    main()
