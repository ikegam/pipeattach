# Two E220 in Strict Mode that aren't there: SF9/125 kHz, one channel, and what
# costs packets on the real ones. usage: ruby air.rb DIR SECONDS
# Makes DIR/1 and DIR/2, whose modem addresses are 1 and 2. Prints what went out.
require 'pty'
require 'io/console'
dir, seconds = ARGV[0], ARGV[1].to_f
Modem = Struct.new(:n, :io, :slave, :queue, :lost)
modems = [1, 2].map do |n|
  io, slave = PTY.open
  slave.raw!
  File.symlink(slave.path, "#{dir}/#{n}")
  Modem.new(n, io, slave, [], false)
end
clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
airtime = ->(n) { (47.25 + ((8 * n + 32) / 28.0).ceil * 5) * 0.004096 }
strict = ->(b) { b = [b.bytesize + 1].pack('C') + b; b + [b.bytes.inject(:^)].pack('C') }
start, air, sent, total = clock[], nil, 0, 0.0
$stdout.sync = true
while (now = clock[]) < start + seconds
  if air && now >= air[:end]
    to = modems[2 - air[:from].n]
    dest = air[:to].unpack1('n')
    to.io.write(strict[air[:to] + air[:data] + "\xD0".b]) if !to.lost && [0xFFFF, to.n].include?(dest)
    puts format('%6.2f %d>%s %3d bytes %s%s', now - start, air[:from].n, dest == 0xFFFF ? 'all' : dest, air[:data].bytesize,
                air[:data][0, 6].unpack1('H*'), to.lost ? ' LOST' : '')
    air = nil
  end
  modems.each { _1.lost = false } unless air
  # The modem looks for a free channel, and takes a moment to begin.
  ready = modems.select { |m| m.queue[0] && now >= m.queue[0][0] }
  if !air && (m = ready.sample)
    _, to, data = m.queue.shift
    air = { from: m, to:, data:, end: now + airtime[data.bytesize] }
    sent += 1
    total += airtime[data.bytesize]
  end
  IO.select(modems.map(&:io), nil, nil, 0.004)&.first&.each do |io|
    m = modems.find { _1.io == io }
    b = io.readpartial(4096)
    if b == "\xFF\xFF\xC1\xA0\x05".b
      io.write(strict[b + "\x00\x00\x09\x88\xC7".b])
      next
    end
    # Writing to a modem that is receiving costs it that packet.
    m.lost = true if air && air[:from] != m
    b.byteslice(3..).scan(/.{1,197}/mn) { |d| m.queue << [now + 0.05, b[0, 2], d] }
  end
end
puts format('sent %d, %.1f s on air', sent, total)
