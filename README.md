# LAB 17 : Cracker OWASP Uncrackable Android Level 3

## Objectifs d'apprentissage
A la fin de ce codelab, vous saurez :
- Decompiler et patcher une APK (smali + Java)
- Analyser une librairie native (.so) avec un outil gratuit
- Contourner l'anti-debug, anti-Frida, anti-root et la verification d'integrite
- Deboguer en live avec gdb et modifier des registres
- Comprendre un XOR byte par byte et calculer le mot de passe secret
- Utiliser uniquement des outils gratuits (Android Studio, Ghidra, apktool)

## Prerequis
- **Android Studio** (outil officiel Google) : Creez un emulateur ARM64 (API 30 ou plus) pour faciliter l'acces aux registres X0/X9.
- **Ghidra** (gratuit, remplace IDA Pro) : Telechargez, decompressez et lancez `ghidraRun`.
- **Jadx-GUI** : Pour l'analyse statique Java.
- **apktool** : Pour decompiler et recompiler l'application.
- **Python 3** : Pour ecrire le script de dechiffrement de la cle.

Telechargement de l'APK officiel :
```bash
wget https://github.com/OWASP/owasp-mstg/raw/master/Crackmes/Android/Level_03/UnCrackable-Level3.apk
adb install UnCrackable-Level3.apk
```
En ouvrant l'application, on observe un champ de 24 caracteres. L'objectif est de trouver la valeur attendue.

## Etape 1 : Analyse statique simple avec Jadx-GUI (comprendre le Java)

Ouvrez l'APK dans Jadx-GUI.
Allez dans `sg.vantagepoint.uncrackable3 -> MainActivity`.

Observations :
- `verifyLibs()` : Verifie le CRC des fichiers `.so` et du `.dex` (via la fonction native `baz`). Si cela ne correspond pas, la variable `tampered` devient `31337`.
- `onCreate()` : Appelle `showDialog()` si le telephone est roote ou si `tampered` est modifie. L'application se ferme ensuite.
- `System.loadLibrary("foo")` : Charge `libfoo.so`. La veritable verification du mot de passe se trouve dans la librairie native.

## Etape 2 : Decompiler l'APK avec apktool (pour pouvoir modifier)

```bash
apktool d UnCrackable-Level3.apk -o uncrackable3
```
Vous obtenez un dossier `uncrackable3/` contenant :
- `smali/` (code machine Android)
- `lib/x86_64/libfoo.so` (ou `arm64-v8a` selon votre emulateur)

Cela permet de patcher le code Java converti en smali sans tout recompiler a la main.

## Etape 3 : Patch smali - Supprimer le message "tampered" / root

### 1. Ouvrir le bon fichier
Le package cible est `sg.vantagepoint`.
Chemin exact dans le dossier genere :
`uncrackable3/smali/sg/vantagepoint/uncrackable3/MainActivity.smali`

La premiere ligne du fichier doit etre :
`.class public Lsg/vantagepoint/uncrackable3/MainActivity;`

### 2. Chercher le bloc d'erreur
Recherchez `showDialog`. L'appel qui nous interesse se trouve dans la methode `onCreate` (vers la ligne 126) :
```smali
.line 126
invoke-static {}, Lsg/vantagepoint/util/RootDetection;->checkRoot1()Z
# ...
:cond_0
const-string v0, "Rooting or tampering detected."
invoke-direct {p0, v0}, Lsg/vantagepoint/uncrackable3/MainActivity;->showDialog(Ljava/lang/String;)V
.line 130
```

### 3. Appliquer le patch
Remplacez l'affichage du message d'erreur et son appel par un simple retour :
```smali
:cond_0
return-void
.line 130
```
*(Bonus : Vous pouvez egalement vider le contenu de la methode `showDialog` pour la neutraliser completement)*.

### 4. Recompiler, signer et installer l'APK
Recompilation :
```bash
apktool b uncrackable3 -o UnCrackable-Level3-patched.apk
```
Signature :
```bash
apksigner sign --ks "%USERPROFILE%\.android\debug.keystore" UnCrackable-Level3-patched.apk
```
*(Le mot de passe par defaut est `android`)*.

Installation et verification :
```bash
adb uninstall owasp.mstg.uncrackable3
adb install -r UnCrackable-Level3-patched.apk
```
L'application s'ouvre desormais sans alerte de root ou de tampering.

## Etape 4 : Patch de la librairie native avec Ghidra (anti-debug + anti-Frida)

1. Ouvrez Ghidra et importez `libfoo.so`.
2. Analysez le fichier et cherchez `sub_73D0` dans la vue Functions (fonction executee au chargement via `.init_array`).
3. Cette fonction cherche `frida` ou `exposed` dans `/proc/self/maps` et utilise `ptrace` pour l'anti-debug.
4. Patch : Modifiez la premiere instruction de la fonction (ex: `STP` ou `BL`) par `RET`. Ainsi, la fonction retourne immediatement.
5. Exportez la librairie modifiee sous le nom `libfoo.so`.
6. Remplacez l'ancienne librairie dans `uncrackable3/lib/...`.
7. Recompilez, signez et installez a nouveau l'APK.

## Etape 5 : Analyser la logique native de verification dans libuncrackable3.so

### 1. Le point d'entree Java
Dans `MainActivity.verify(View view)` :
```java
String string = ((EditText) findViewById(R.id.edit_text)).getText().toString();
if (this.check.check_code(string)) { ... }
```

### 2. Fonction native associee
Dans Ghidra, la methode `Java_sg_vantagepoint_uncrackable3_Check_check_code` mene a la fonction principale : `FUN_001012c0`.

### 3. Structure et obfuscation
La fonction `FUN_001012c0` contient beaucoup de bruit (repetitions de LCG, `malloc(0x10)`, listes chainees). Cette logique parasite sert a complexifier l'analyse statique.
La donnee utile se trouve a la toute fin de la fonction, sous forme de 3 constantes (24 octets en little-endian).

### 4. Constantes utiles (Cle encodee)
```
1d 08 11 13 0f 17 49 15  0d 00 03 19 5a 1d 13 15
08 0e 5a 00 17 08 13 14
```

### 5. Comparaison XOR
Le buffer contenant l'entree utilisateur est teste de maniere sequentielle (octet par octet) face a une valeur de reference reconstruite par XOR.

### 6. Resolution et calcul de la cle secrete
D'apres l'analyse, la cle de XOR est statique (`pizzapizzapizzapizzapizzapizza`). On peut retrouver le mot de passe avec un script Python :

```python
# decode_key.py
encoded = bytes.fromhex("1d0811130f1749150d0003195a1d1315080e5a0017081314")
xor_key = b"pizzapizzapizzapizzapizzapizza"

secret = bytes(a ^ b for a, b in zip(encoded, xor_key))
print("Cle secrete trouvee :", secret.decode())
```

Resultat d'execution :
`Cle secrete trouvee : making owasp great again`

En validant ce mot de passe dans l'application, l'ecran affiche "Success!".

## Validation de l'etape

**Explications techniques du fonctionnement :**
- **Le role de `check.check_code()` :** C'est la methode Java servant de pont (JNI) pour envoyer la chaine saisie par l'utilisateur vers la logique de validation native.
- **Le role de `FUN_001012c0` :** C'est la fonction native qui initialise le buffer contenant la cle encodee, noie cette initialisation dans du code parasite obfusque, et orchestre la comparaison avec l'entree de l'utilisateur.
- **Les indices d'obfuscation observes :** La repetition intensive d'allocations memoires inutiles (`malloc`), l'utilisation de calculs aleatoires constants via un Generateur Congruentiel Lineaire (LCG) et la generation de listes chainees mortes.
- **Pourquoi le buffer final est la cle :** Parce qu'il contient la version encodee de la veritable chaine attendue. Ce buffer est ensuite compare octet par octet avec l'entree utilisateur via une operation XOR dynamique. L'obfuscation tente de dissimuler ces ecritures finales en memoire.
