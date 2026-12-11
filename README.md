# Zeek ашиглан сүлжээний сэжигтэй үйлдлийг илрүүлэх нь

Бакалаврын судалгааны ажлын скрипт, тохиргоо, үнэлгээний код. Тайлангийн «Хавсралт»-д дурдсан бүх файл энд байна.

- Zeek хувилбар: 8.0.4
- Туршилтын орчин: VMware дээр Open vSwitch-ийн SPAN (mirror) порттой лаборатори
- Илрүүлсэн үйлдлүүд: port scan, SSH brute force, DNS tunneling, өгөгдөл гадагш илгээх

## Хавтасны бүтэц

| Зам | Агуулга |
|---|---|
| `zeek/thesis/` | Zeek-ийн илрүүлэх багц: `scan.zeek`, `trw.zeek`, `upsd.zeek`, `ssh_bruteforce.zeek`, `dns_tunnel.zeek`, `exfil.zeek`, `config.zeek` |
| `zeek/local-additions.zeek`, `local.zeek` | Zeek-д багцыг ачаалах тохиргоо |
| `analysis/` | Үнэлгээний код `evaluate.py`, `make_netinfo.py`, хэвийн урсгалаас тохируулсан босго `thresholds_A2.zeek`, `netinfo.zeek`, `ssh_calib.zeek`, `run_grid.sh` |
| `traffic/` | Port scan, SSH халдлагын хувилбар (`scenarios_*.sh`), хэвийн урсгал (`benign_traffic.py`, `service_outage.sh`), ground truth бичих `gt_run.sh` |
| `benign_dns.py`, `benign_exfil.py`, `dns_exfil.sh` | DNS болон өгөгдөл гадагш илгээх туршилтын хэвийн урсгал, халдлагын скрипт |
| `results/ssh/`, `results/dns/`, `results/exfil/` | Туршилт тус бүрийн тохиргоо ба үнэлгээний скрипт |
| `convert.py`, `filebeat.yml` | Zeek-ийн логийг JSON болгож Filebeat-ээр Elasticsearch-д оруулах файлууд. Нууц үгийг `ES_PWD` орчны хувьсагчаар өгнө |
| `screenshots/` | Тайланд ашигласан терминал, Kibana-ийн дэлгэцийн зургууд (файл бүрийн тайлбар `screenshots/README.md`-д) |
| `kibana/export.ndjson` | Kibana-ийн хадгалсан объектууд (Stack Management, Saved Objects, Import-оор оруулна) |

## Zeek багцыг ажиллуулах

1. `zeek/thesis/` хавтасыг Zeek-ийн `share/zeek/site/` дотор хуулна.
2. `local.zeek` файлд дараах мөрийг нэмнэ:

   ```
   @load thesis
   ```
3. Босго утгыг `zeek/thesis/config.zeek` ба `analysis/thresholds_A2.zeek`-д өөрчилнө. Дотоод сүлжээний хаяг, үл тооцох хаягийг `config.zeek`-д бичнэ.
4. PCAP файл дээр шалгахдаа:

   ```
   zeek -C -r файл.pcap local.zeek
   ```
   Анхааруулга `notice.log` файлд бичигдэнэ.

## Үнэлгээ

`analysis/evaluate.py` нь Zeek-ийн анхааруулгыг ground truth файлтай тулгаж TP, FN, FP, Precision, Recall, F1, цагт ногдох буруу анхааруулгыг гаргана. Гурван горимтой:

```
python3 analysis/evaluate.py calibrate --features benign/thesis_features.log --detector scan_port --metric unique_failed_ports
python3 analysis/evaluate.py sweep --gt gt.csv --features test/thesis_features.log --detector scan_port --metric unique_failed_ports --hours 6
python3 analysis/evaluate.py alerts --gt gt.csv --notices test/notice.log --hours 6
```

Ground truth файлыг `traffic/gt_run.sh` туршилт бүрийн эхлэх, дуусах цаг, хэрэглэсэн IP хаягаар бөглөнө.

## Хэрэглээний тайлбар

- `traffic/` доторх скриптүүд лабораторийн IP хаяг (Kali, клиент, сервер машин)-д зориулагдсан. Өөр сүлжээнд ажиллуулахдаа скрипт дээрх хаягийг солино.
- Халдлагын скриптүүдийг зөвхөн өөрийн лабораторид ажиллуулна.
- Туршилтын PCAP файл хэмжээгээр том тул репозиторт оруулаагүй.
