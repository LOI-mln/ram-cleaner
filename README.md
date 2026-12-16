<p align="center">
  <img src="logo.png" width="128" alt="Logo de RAM Cleaner">
</p>

# RAM Cleaner

Petit utilitaire macOS pour voir ce qui occupe la mémoire et la libérer.
Tout tient dans un seul fichier Swift (SwiftUI), sans dépendance ni projet Xcode.

## Fonctionnalités

- **État de la mémoire**, avec le même découpage que le Moniteur d'activité :
  apps, système, compressée, cache, swap utilisé et niveau de pression.
- **Les 10 plus gros consommateurs**, regroupés par application, avec un bouton
  « Quitter » à confirmation. Les apps sont fermées proprement, elles peuvent
  donc proposer d'enregistrer.
- **Tout le reste aussi** : une ligne résume ce que pèsent les autres processus
  et « Tout afficher » déplie la liste complète. Les services système (root,
  WindowServer…) y figurent, sans bouton « Quitter ».
- **Sessions Claude Code en terminal** reconnues et affichées avec leur version
  et leur âge, au lieu d'un simple numéro comme `2.1.330`.
- **Purge du cache** via la commande `purge` de macOS (le mot de passe
  administrateur est demandé par le système).
- **Fenêtre toujours au premier plan**, pour ne pas la perdre derrière des
  fenêtres en mosaïque, et une icône dans la barre de menus.

## Installation

Prérequis : macOS 15 ou plus récent et les outils en ligne de commande Xcode
(`swiftc`).

```bash
./build.sh           # crée « RAM Cleaner.app » dans ce dossier
./build.sh install   # l'installe dans /Applications et la lance
```

L'icône de l'app est dessinée par l'app elle-même au moment de la compilation.

## Bon à savoir

Vider la RAM « à la main » sert rarement : macOS garde volontairement des
fichiers en cache et les libère tout seul dès qu'une app a besoin de place.
La purge ne touche que ce cache. Le vrai gain vient de la fermeture des
processus gourmands, d'où la liste.

## Options en ligne de commande

Le binaire `RAM Cleaner.app/Contents/MacOS/RAMCleaner` accepte :

| Option | Effet |
| --- | --- |
| `--dump` | affiche l'état mémoire, les totaux et les 25 plus gros processus dans le terminal |
| `--snapshot fichier.png` | enregistre une image de l'interface |
| `--icon fichier.png` | enregistre le logo en 1024 × 1024 |
