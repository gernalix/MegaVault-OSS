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
