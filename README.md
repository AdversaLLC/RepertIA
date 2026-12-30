# Just-in-Time File Recovery

Recover lost files from disk images, and find out what each recovered file really is.

By Joshua Just. Built on [RepertIA](https://github.com/silvexe/RepertIA) 3.0.8 by silvexe, and published under the same
licence, AGPL-3.0-or-later. It is a separate project: silvexe does not maintain or endorse it. In the program's texts the
short name is **JustInTime**.

**Status: early development.** Don't rely on it as the only tool for a real case.

## What it adds to RepertIA

- **Every carved file is examined from its bytes**: real type, whether it is complete, truncated or damaged, the date
  inside the file, duplicates, and a proposed name. Nothing is renamed, moved or deleted.
- **AI models are recognised** (GGUF, safetensors, PyTorch, ONNX, HDF5) from their headers. They are never loaded.
- **Python files get a name from their own code**, read without running it.
- **DOS-era formats**: Creative Voice, LZH, DOS programs and Genus image libraries.
- **Julia and Just.jl**: `julia/Esame` is the recogniser in Julia; `julia/Regole` holds decision rules in
  [Just.jl](https://github.com/AdversaLLC/Just.jl), answered by Prolog and able to explain themselves. The program still
  uses the Python version, and the tools below check that both agree.
- **`hailstorm/`**: separate recovery engines (recsort, filehunter, recoverkit, recoverx). They run on their own and are not
  connected to the interface yet.

## Start (Linux)

```sh
sudo apt install sleuthkit testdisk
python3 -m pip install pytsk3 pillow
python3 src/forense_gui.py
```

The interface opens in your browser and listens only on your own computer. From the command line:

```sh
python3 src/forense_agent.py prepara --image copy.img --case my-case --carving --lingua en
```

Work on an image, never on the failing drive itself. If a drive is failing, image it first with `ddrescue`.

## Tests

```sh
python3 tools/prova_esame_recuperati.py
python3 tools/confronto_julia.py        # needs julia
python3 tools/confronto_regole.py       # needs julia, swipl and scryer-prolog
```

Tested so far on small FAT and ext4 images. **Not tested**: NTFS, real or failing drives, Windows, macOS. The
[change log](CHANGELOG.en.md) says what was tested and what wasn't.

`VALIDATION.md`, `docs/prove/`, the manual and the packaging scripts in `build/` come from RepertIA and keep its name. Its
validation results belong to RepertIA 3.0.8, and have not been repeated on this version.

## Licence

AGPL-3.0-or-later, see [LICENSE](LICENSE). RepertIA is Copyright (C) 2026 silvexe (Antonio Silvestre); changes are
Copyright (C) 2026 Joshua Just. RepertIA's additional permission for The Sleuth Kit is in
[its README](docs/REPERTIA-README.md#license) and still applies to its code. Other components:
[THIRD_PARTY_LICENSES.en.md](THIRD_PARTY_LICENSES.en.md).
