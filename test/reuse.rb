# Counts how much of the Linux program firmware shares, in lines of code:
# without blank lines, comments and tests.
def lines(*files)
  files.sum do |f|
    text = File.read(f).gsub(/^#\[cfg\(test\)\]\npub fn .*?^\}\n/m, '').sub(/^#\[cfg\(test\)\]\n(pub )?mod \w+ \{.*\z/m, '').gsub(%r{/\*.*?\*/}m, '')
    text.lines.count { |l| l !~ %r{\A\s*(//.*)?\Z} }
  end
end

LINUX = ['src/main.rs', 'src/port.rs']
library = lines(*Dir['src/**/*.rs'] - LINUX)
kiss = lines('tncattach/KISS.c')
serial = lines('tncattach/Serial.c')
main = lines(*LINUX)
shared = library + kiss
all = shared + serial + main
puts "library #{library}, KISS.c #{kiss}, Serial.c #{serial}, main.rs and port.rs #{main}"
puts "shared with firmware: #{shared} of #{all} lines, #{(100.0 * shared / all).round}%"
