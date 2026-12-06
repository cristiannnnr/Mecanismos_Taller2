"""Pruebas de netlab.

Se ejecutan con la biblioteca estándar (``python -m unittest``) porque el
``.venv`` no trae pytest. Las pruebas de integración que requieren el
laboratorio de namespaces (root) se auto-omiten cuando no es posible
ejecutarlas, mediante ``require_lab`` en ``netlab.tests.util``.
"""
