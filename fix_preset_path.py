import io
p = 'server/src/presets.rs'
s = io.open(p, encoding='utf-8').read()

# description (Rust normal string, double backslashes in source)
old_desc = 'C:\\\\ProgramData\\\\FleetControl\\\\agent-new.exe'
new_desc = 'C:\\\\ProgramData\\\\FleetControl\\\\files\\\\agent-new.exe'
n1 = s.count(old_desc)
s = s.replace(old_desc, new_desc)

# powershell script (raw string, single backslashes in source)
old_ps = "C:\\ProgramData\\FleetControl\\agent-new.exe"
new_ps = "C:\\ProgramData\\FleetControl\\files\\agent-new.exe"
n2 = s.count(old_ps)
s = s.replace(old_ps, new_ps)

# the instruction line inside Write-Output also references the path
old_wo = 'File transfer tab -> destination C:\\ProgramData\\FleetControl\\agent-new.exe'
new_wo = 'File transfer tab -> destination C:\\ProgramData\\FleetControl\\files\\agent-new.exe'
n3 = s.count(old_wo)
s = s.replace(old_wo, new_wo)

print('desc:', n1, 'ps:', n2, 'wo:', n3)
assert n1 >= 1 and n2 >= 2, 'replacement counts wrong'
io.open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('preset path fixed')
