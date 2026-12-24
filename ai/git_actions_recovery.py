"""Retired private runner interface. This distribution cannot provision runners."""


def recover_repository(path, repo):
    raise ValueError("Runner provisioning is disabled")


def recover(*args, **kwargs):
    raise ValueError("Runner provisioning is disabled")
