# MegaVault

MegaVault è un registro locale di progetti, repository, comandi e servizi.
La CLI interroga un database SQLite e controlla la coerenza dei dati.
In questa edizione si può provare l'intero percorso, dalla creazione di un
registro dimostrativo fino alla consultazione del contesto di un progetto.

## Prova locale

Da un checkout Git pulito, su Linux con Python 3.12 e Git recente, esegui

```sh
python3 -B tools/check_release.py
```

Il comando ricostruisce i file del commit corrente in una directory temporanea
con una home dedicata. Verifica l'indice, crea un registro sintetico, applica
le migrazioni e mostra il contesto di un progetto di esempio. Al termine
stampa `PASS smoke` ed elimina l'ambiente di prova. Il comando usa solo i file
del commit. Prima di eseguirlo controlla che il codice sia affidabile.

Per la suite completa serve anche Node.js per le verifiche JavaScript.
Non occorrono un account GitHub, una sessione Telegram o un dispositivo connesso.

```sh
python3 -B tools/check_release.py --suite all
```

Puoi eseguire separatamente le verifiche della CLI e delle librerie con
`--suite core`, quelle del writer Git con `--suite writer` e quelle dei
controlli Android con `--suite adb`.

## Verifiche su GitHub

I workflow partono sui push a `main` e ai rami `ci/**`, sulle pull request
verso `main` e manualmente da **Actions → Run workflow**.

| Workflow | Verifiche |
| --- | --- |
| [CI](https://github.com/gernalix/MegaVault-OSS/actions/workflows/ci.yml) | Esegue in parallelo le suite `smoke`, `core`, `writer` e `adb` di `check_release.py`. Compila due volte il lettore Android con SDK 36, confronta i JAR e verifica il DEX. Prova l'interfaccia mobile in Chrome con un server locale e Telegram simulato. |
| [Audit](https://github.com/gernalix/MegaVault-OSS/actions/workflows/audit.yml) | Cerca segreti nella cronologia del commit con Gitleaks e oscura i valori nei log. Controlla i workflow con actionlint e zizmor, Python con Ruff e JavaScript con Node.js. |

I job sono limitati a questo repository pubblico e ai runner standard
`ubuntu-24.04` di GitHub. Usano permessi di sola lettura e dati sintetici.
Non richiedono segreti, non contattano dispositivi e non pubblicano artefatti.
Le dipendenze Python della CI sono fissate per versione e SHA-256 in
[`.github/ci/`](.github/ci/). La verifica del lettore su un telefono reale
resta separata.

## Componenti

| Percorso | Funzione |
| --- | --- |
| [megavault.py](megavault.py) | Ingresso della CLI |
| [ai/](ai/) | Registro, inventario, controlli, cronologia e interfaccia locale |
| [ai/installation.py](ai/installation.py) | Schemi vuoti e lettura delle impostazioni private |
| [tools/git_writer/](tools/git_writer/) | Coordinamento delle operazioni Git |
| [tools/skill_evaluation/](tools/skill_evaluation/) | Schemi vuoti e calcoli statistici autonomi |
| [tools/systemd/](tools/systemd/) | Modelli di unità da adattare prima di qualsiasi installazione |
| [tests/fixtures/](tests/fixtures/) | Schemi e casi sintetici |

## Dati e autorizzazioni

La prova locale non richiede i dati di un'installazione esistente. Per un
ambiente operativo, segui la [guida ai dati privati](ai/PRIVATE_STORAGE.md).
Il profilo e le regole locali risiedono nel database privato del proprietario.
Le integrazioni richiedono una configurazione dedicata e le autorizzazioni dei
servizi interessati. I modelli non installano unità, non assegnano permessi e
non attivano runner.

L'archivio operativo, le campagne di valutazione, i flussi di distribuzione e
le configurazioni specifiche di un'installazione sono esclusi da questa edizione.
Le [guide di esempio](ai/GLOBAL_INDEX.md) illustrano i criteri generali.

## Licenza

I contenuti distribuiti con MegaVault sono rilasciati con licenza
[Apache-2.0](LICENSE). Le dipendenze esterne conservano le proprie licenze.
