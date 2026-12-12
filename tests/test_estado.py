"""Un paso está aprobado si una cadena de pasos aprobados lleva de su base a su árbol (ADR-0007,
punto 6). Lo demás lo analizan el post-commit, el post-merge y el pre-push."""

from basalto import estado


def test_un_paso_aprobado_se_compone_en_una_cadena(repo):
    estado.aprobar(repo.raiz, "a", "b")
    estado.aprobar(repo.raiz, "b", "c")
    assert estado.aprobado(repo.raiz, "a", "b")
    assert estado.aprobado(repo.raiz, "a", "c")
    assert not estado.aprobado(repo.raiz, "c", "a")
    assert not estado.aprobado(repo.raiz, "a", "d")


def test_un_arbol_igual_a_la_base_cuenta_como_aprobado(repo):
    assert estado.aprobado(repo.raiz, "a", "a")


def test_un_paso_hacia_un_arbol_aprobado_no_aprueba_el_paso_que_llego_a_el(repo):
    """El commit vacío tras un --no-verify aprueba el paso de su árbol a sí mismo, no el previo."""
    estado.aprobar(repo.raiz, "v", "v")
    estado.aprobar(repo.raiz, "v", "w")
    assert not estado.aprobado(repo.raiz, "a", "v")
    assert not estado.aprobado(repo.raiz, "a", "w")


def test_volver_a_un_arbol_anterior_no_se_aprueba_por_composicion(repo):
    """Un revert vuelve a un árbol al que el gate aprobó llegar, pero desde otro: ese paso no se
    compone con los aprobados y lo analiza el post-commit."""
    estado.aprobar(repo.raiz, "a", "b")
    estado.aprobar(repo.raiz, "b", "c")
    assert not estado.aprobado(repo.raiz, "c", "b")
    assert not estado.aprobado(repo.raiz, "c", "a")


def test_un_commit_registrado_como_no_aprobado_se_reconoce(repo):
    assert not estado.no_aprobado(repo.raiz, "c1")
    estado.marcar_no_aprobado(repo.raiz, "c1")
    assert estado.no_aprobado(repo.raiz, "c1")
    assert not estado.no_aprobado(repo.raiz, "c2")
