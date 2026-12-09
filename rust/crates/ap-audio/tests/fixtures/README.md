Half a second of a 1 kHz sine (peak 1448), made with ffmpeg 8 (`F=/opt/homebrew/bin/ffmpeg`):

    $F -f lavfi -i "sine=frequency=1000:sample_rate=44100:duration=0.5" -af volume=0.5 -ac 2 -c:a alac -sample_fmt s16p sine1k_44100_alac16.caf
    $F -f lavfi -i "sine=frequency=1000:sample_rate=48000:duration=0.5" -af volume=0.5 -ac 2 -c:a alac -sample_fmt s32p sine1k_48000_alac24.caf
    $F -f lavfi -i "sine=frequency=1000:sample_rate=44100:duration=0.5" -af volume=0.5 -ac 2 -c:a aac -b:a 128k -f adts sine1k_44100_aaclc.aac
    $F -i sine1k_44100_alac16.caf -f s16le -c:a pcm_s16le sine1k_44100_alac16.s16le         # ffmpeg's decode (lossless reference)
    $F -i sine1k_44100_aaclc.aac -f s16le -c:a pcm_s16le sine1k_44100_aaclc.ffmpeg.s16le     # ffmpeg's decode (AAC reference)

ffmpeg's ALAC encoder always writes 4096 frames per packet (AirPlay uses 352); the tests build the magic cookie
with that frame length.
