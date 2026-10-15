"""Prints SHA-256 hashes of python-validity's capture programs (cmd 0x02) for synthetic inputs.

Usage: python3 tools/gen_test_vectors.py <path to python-validity checkout>
The results are the expected values in src/prog.rs tests.
"""
import hashlib, sys
from struct import unpack
sys.path.insert(0, sys.argv[1])
from validitysensor.sensor import Sensor, CaptureMode
from validitysensor.hw_tables import dev_info_lookup
from validitysensor.table_types import SensorTypeInfo, SensorCaptureProg
from validitysensor import timeslot as prg

# Must match synthetic_factory() / synthetic_calib() in src/prog.rs.
FACTORY = bytes(0x70 + (i * 7) % 40 for i in range(112))
CALIB = bytes((i * 31 + 7) % 251 for i in range(112 * 120))

class Rom: pass
rom = Rom(); rom.major, rom.minor, rom.build, rom.u1, rom.product = 6, 7, 164, 0, 0x30
s = Sensor()
s.device_info = dev_info_lookup(0x190, 0x4a)
s.type_info = SensorTypeInfo.get_by_type(0x199)
s.rom_info = rom
s.key_calibration_line, s.calibration_frames, s.calibration_iterations = 0x38, 3, 3
s.hardcoded_prog = SensorCaptureProg.get(rom, 0x199, 0x18, 0x19)
lines_2d = [unpack('<L', v)[0] for k, v in prg.split_chunks(s.hardcoded_prog) if k == 0x2f][0]
s.lines_per_frame = lines_2d * s.type_info.repeat_multiplier
s.bytes_per_line = s.type_info.bytes_per_line
s.factory_calibration_values = FACTORY
for calib in [b'', CALIB]:
    s.calib_data = calib
    for m in [CaptureMode.CALIBRATE, CaptureMode.IDENTIFY, CaptureMode.ENROLL]:
        print(m.name.lower(), 'calib' if calib else 'none', hashlib.sha256(s.build_cmd_02(m)).hexdigest())
