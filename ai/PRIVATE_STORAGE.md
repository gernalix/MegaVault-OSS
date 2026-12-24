# Dati privati e prima pubblicazione

La [regola canonica](MEGAVAULT_PROTOCOL.md#database) vale anche nei repository
privati. Prima di intervenire controlla [i criteri di esempio](META_INFRASTRUCTURE.md),
il proprietario dello schema e gli altri processi che scrivono o leggono i dati.
Un archivio storico resta privato anche se il software che lo legge diventa pubblico.

## Decidere dove scrivere

| Contenuto | Destinazione |
| --- | --- |
| Programma, migrazioni, esempi, dati inventati e test | Git, dopo revisione |
| Identità, dispositivi, destinazioni, regole, attività e dati di dominio | SQLite privato già gestito dal progetto |
| Media, documenti, esportazioni, backup | Directory private esterne, con metadati e riferimenti relativi in SQLite |
| Diagnostica | Contatori e categorie di errore, senza valori, query, URL, stack con percorsi personali o contenuti |
| Segreti | 1Password, risoluzione puntuale dal processo autorizzato |
| Cookie e sessioni | Profilo privato autorizzato, separato da database e dump |

Riusa percorsi e API dell'applicazione. I cataloghi condivisi hanno un unico
proprietario delle migrazioni. Su Android usa lo spazio privato dell'app e
controlla anche le regole di backup e trasferimento. Per un nuovo progetto
Fedora usa la directory dati XDG del progetto e la directory di stato XDG per
i log. Imposta `umask 077`, directory dedicate `0700`, file `0600`. Mantieni i
permessi delegati necessari a servizi di sistema distinti. SQLite ordinario
lascia leggibili i dati a chi accede al file. Proteggi anche supporto, vecchie
copie, file ausiliari, cestino e volume di destinazione.

Per i nuovi dati usa colonne tipizzate, chiavi stabili e vincoli specifici.
Esempio per una destinazione facoltativa, senza configurazione predefinita
e senza segreti.

```sql
CREATE TABLE IF NOT EXISTS destinations (
    service TEXT NOT NULL,
    external_id TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (service, external_id)
);
```

L'assenza di una destinazione autorizzata disattiva l'invio. Un inventario
o una nota di migrazione non autorizzano né Datasette né la sincronizzazione.
Per una consultazione crea una proiezione nuova con elenco positivo di tabelle,
colonne e righe ammesse, senza accesso SQL al database operativo. Verifica
anche API, metadati, download, cache, join e rotte dei plugin.

## Migrazione e ripristino

1. Censire scrittori, versioni, file laterali, vincoli e lettori. Verificare
   spazio e percorso fisico fuori da ogni checkout, compresi i worktree.
   Conservare la fonte e l'ultima copia buona. Concordare un punto di arresto
   col proprietario se più supporti devono cambiare insieme.
2. Acquisire il lock del proprietario. Usare l'API di backup SQLite sulla vista
   consistente dei dati confermati, inclusi i dati nel WAL. Riaprire la copia,
   verificare schema, `integrity_check`, `foreign_key_check` e contenuti. Una
   copia del solo file principale a caldo può perdere dati.
3. Provare la migrazione additiva su una copia. Usare parametri SQL, controllare
   conflitti e duplicati, confrontare conteggi e contenuti in entrambe le direzioni
   incluse relazioni, allegati e checkpoint. Una seconda esecuzione deve essere
   innocua. Eseguire lo stesso controllo in transazione prima del commit.
4. Riaprire e verificare come l'applicazione, confrontare la copia iniziale e
   controllare il primo ciclo completo. Interrompere al primo disallineamento.
   Per il recupero isolare lo stato corrente, verificare una copia ripristinata
   in una nuova directory, preservare le eventuali nuove scritture e ricollegare
   il lettore solo dopo la riconciliazione. Mai sovrascrivere una fonte live.

Per strumenti gestiti da MegaVault, `ai.private_storage.backup(db, folder)`
restituisce una nuova copia verificata, senza sovrascrivere le precedenti.
`with private_storage.migration(db, folder) as conn:` acquisisce `BEGIN IMMEDIATE`
e crea il backup prima di cedere il controllo al codice del proprietario.
Usa `execute`, senza `executescript`, commit intermedi o DDL distruttivo.
Le verifiche applicative restano a carico del chiamante. Il modulo non esegue
migrazioni automatiche e non isola SQL fornito da terze parti.

Per lo storico del contesto, `tools/import_context_history.py` prende
`--source`, `--revision` completa e `--folder` esterna e crea un archivio locale
con backup. Ripetere con `--verify` per confrontare ogni partizione con la
stessa revisione. Il produttore conserva il suo database di servizio.

## Verificare l'indice e la prima pubblicazione

Escludi anche WAL, SHM, journal, copie, dump, esportazioni e configurazioni
locali. Un file già tracciato rimane nell'indice anche dopo aver aggiornato
`.gitignore`. Prima di rimuoverlo dall'indice conserva e verifica la copia privata.

```sh
python3 -B tools/private_source.py --repo "$SOURCE" --changed-only
python3 -B tools/private_source.py --repo "$SOURCE"
```

Il primo controllo legge i blob in stage. Il secondo esamina l'intero indice
e riporta solo conteggi per categoria. Gli esiti 0, 1 e 2 indicano rispettivamente
nessun rilievo automatico, revisione necessaria ed errore bloccante. Sono filtri
euristici. Esaminare manualmente anche i file senza rilievi, i nomi, le stringhe
di test, gli identificativi e i metadati. I binari e le eccezioni sintetiche
richiedono una valutazione separata.

Per avviare una prima cronologia prepara fuori da Git un manifesto JSON privato
`0600`. `revision` contiene lo SHA completo di HEAD. Per ogni file espressamente
approvato inserisci in `files` un oggetto con `path` relativo, `mode` Git
(`100644` o `100755` come stringa), `sha256` del contenuto Git e `role`
(`code`, `schema`, `migration`, `synthetic`, `example`, `documentation` o `license`).
La revisione e le impronte devono provenire dalla verifica dei singoli file.

```sh
umask 077
python3 -B tools/private_source.py --repo "$SOURCE" --review "$MANIFEST" --candidate "$NEW_DIR"
gitleaks git --redact --no-banner "$NEW_DIR"
```

`NEW_DIR` deve essere una destinazione nuova sotto una directory privata.
Il comando produce localmente una sola radice, con identità neutra e senza
remoti. Verifica oggetti, ref, autori, nomi, modalità e byte riletti. I vecchi
ref restano nel repository privato. Verifica a parte diritti e attribuzioni,
firma e identità definitive, documentazione, issue, PR, allegati, release,
metadati GitHub, log, workflow e runner. Se un segreto era già stato divulgato
serve revoca o rotazione coordinata. Una scansione pulita non la sostituisce.

La creazione del candidato non pubblica, non collega remoti e non cambia la
visibilità. Per le verifiche segui la [regola di esecuzione](MEGAVAULT_PROTOCOL.md#esecuzione-git-locale-e-dipendenze).
Preferisci GitHub Actions sui repository pubblici con runner standard gratuiti
e sole fixture sintetiche. Sui privati mantieni Actions disattivate. Esegui le
verifiche dei dati e dei servizi reali sul sistema proprietario, senza trasferire
dati, segreti o archivi a un runner.

## Archivi e inventari

Conserva i riferimenti allo storico operativo in un registro privato. Verifica
provenienza e impronta prima di leggere un documento. In assenza di una
corrispondenza univoca interrompi la lettura. Non riattivare automazioni
sulla base di una ricevuta storica.

Per ogni sorgente identifica anche collegamenti simbolici e altri nomi dello
stesso file. Escludi dalla consultazione e dalla sincronizzazione il database
operativo, le copie e i file ausiliari. Una selezione per la consultazione può
scrivere nel registro. Usa connessioni in sola lettura per gli audit.

Una prima installazione può creare i soli schemi di configurazione con
`ai.installation.create_tables(conn)` nella transazione di migrazione del
proprietario. La configurazione è facoltativa per la dimostrazione. Non
copiare record di un altro ambiente per inizializzarla.
