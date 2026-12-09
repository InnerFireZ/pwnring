"""Run strict menu helper checks on bytes extracted from the FINAL component."""
import importlib.util,io
from elftools.elf.elffile import ELFFile

def check_menu_final(run,linker,component,temp,root):
 here=root/'analysis/r11c-1304-stock/runtime-port'
 spec=importlib.util.spec_from_file_location('compiled_final_menu',here/'menu-binding/check_menu.py');checker=importlib.util.module_from_spec(spec);spec.loader.exec_module(checker)
 names=['pwn_stock17_menu_next','pwn_stock17_menu_restore']
 extracted=temp/'final-menu-only.o'
 # The leaf helpers have no relocations. GC here isolates the exact final
 # sections for the existing helper-only checker, without recompiling them.
 run([linker,'-r','--gc-sections',*[f'--undefined={n}' for n in names],'-T',here/'component.ld',component,'-o',extracted])
 def functions(path):
  elf=ELFFile(io.BytesIO(path.read_bytes()));result={}
  for name in names:
   entries=elf.get_section_by_name('.symtab').get_symbol_by_name(name);assert len(entries)==1
   symbol=entries[0];section=elf.get_section(symbol['st_shndx']);offset=(int(symbol['st_value'])&~1)-int(section['sh_addr'])
   result[name]=section.data()[offset:offset+int(symbol['st_size'])]
  return result
 assert functions(component)==functions(extracted)
 report=checker.check_compiled(extracted);report['exact_final_component_bytes_preserved']=True;report['recompiled_for_fixture']=False
 return report
