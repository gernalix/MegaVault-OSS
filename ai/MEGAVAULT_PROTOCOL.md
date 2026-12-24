# Guida operativa

I criteri specifici di esempio si trovano in [ai/PROJECT_POLICY.md](PROJECT_POLICY.md).

## Database

Il codice, lo schema e le prove sintetiche possono essere versionati dopo la revisione.
Identità, regole, attività e destinazioni appartengono allo SQLite privato del progetto.
I documenti, gli allegati e i backup restano in directory esterne private. Nel database
si conservano i riferimenti e i metadati. I segreti restano in 1Password e le sessioni
nel profilo autorizzato. Escludere dai servizi di consultazione il database operativo
e tutti i suoi alias. Per i dettagli vedere [Dati privati](PRIVATE_STORAGE.md).

## Esecuzione Git locale e dipendenze

Usare GitHub Actions solo su repository pubblici con runner standard gratuiti e
fixture sintetiche. Tenere disattivate le Actions sui repository privati.
Verificare le migrazioni operative sul sistema proprietario. Tenere gli script di
installazione separati dai test. Nessun servizio è richiesto per usare la demo.

## Segreti, credenziali e 1Password

### Ingresso operativo per ogni login

1. Verificare destinazione e autorizzazione prima di risolvere la credenziale.
2. Seguire la procedura pertinente nella tabella.

| Modalità | Procedura |
| --- | --- |
| Accesso locale | [Login interattivo](#login-interattivo) |
| Attività autorizzata | [Processo delegato](#processo-delegato) |

### Login interattivo

1. Verificare origine e profilo.
2. Usare il gestore 1Password nella sessione autorizzata, senza esportazioni.
3. Controllare soltanto l'esito dell'accesso.

### Processo delegato

1. Verificare l'identità del processo e il minimo insieme di campi richiesti.
2. Risolvere i campi al momento dell'uso senza stamparli né registrarli in SQLite.
3. Bloccare l'operazione se il gestore non è disponibile.
