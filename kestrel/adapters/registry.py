from .detect import Nikto, Nuclei
from .discover import Ffuf
from .exploit import Dalfox, Sqlmap
from .probe import Httpx, Katana
from .recon import Naabu, Nmap, Subfinder

ALL = [Subfinder, Naabu, Nmap, Httpx, Katana, Ffuf, Nuclei, Nikto, Sqlmap, Dalfox]


def for_stage(stage, intrusive=False):
    return [c() for c in ALL if c().stage == stage and (not c().intrusive or intrusive)]
