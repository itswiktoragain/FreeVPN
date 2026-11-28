"""Rasterize the existing vector mark for platform icon resources."""
from PIL import Image,ImageDraw
from pathlib import Path
D=Path(__file__).parent
scale=8
im=Image.new('RGBA',(128*scale,128*scale)); d=ImageDraw.Draw(im)
def pts(x): return [(round(a*scale),round(b*scale)) for a,b in x]
d.rounded_rectangle((4*scale,4*scale,124*scale,124*scale),radius=29*scale,fill='#1d6982')
shield=[(64,22),(101,36),(101,64),(98,78),(90,90),(78,100),(64,107),(50,100),(38,90),(30,78),(27,64),(27,36),(64,22)]
d.line(pts(shield),fill='white',width=8*scale,joint='curve'); d.line(pts([(45,63),(58,76),(83,47)]),fill='white',width=8*scale,joint='curve')
for x,y in [(45,63),(83,47)]: d.ellipse(((x-4)*scale,(y-4)*scale,(x+4)*scale,(y+4)*scale),fill='white')
im.save(D/'freevpn.ico',sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)]); im.save(D/'freevpn.icns')
