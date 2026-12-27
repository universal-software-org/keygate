# Draws the icon at each size with 16x supersampling, positions snapped to whole pixels at small sizes. python3 make.py
from PIL import Image, ImageDraw
S=16
def icon(n, body, hole, locked=False, pad=None):
    k=n*S; im=Image.new('RGBA',(k,k),(0,0,0,0)); d=ImageDraw.Draw(im)
    pad=round(n*(.10)) if pad is None else pad
    l,r=pad,n-pad; t=max(1,round(n*.06)) if pad else 0; b=n-t; w=r-l
    def arch(l,t,r,b,c): 
        m=(r-l)/2; d.pieslice([l*S,t*S,r*S-1,(t+2*m)*S-1],180,360,fill=c); d.rectangle([l*S,(t+m)*S-1,r*S-1,b*S-1],fill=c)
    arch(l,t,r,b,body)
    if locked:
        s=max(1.5,n*.09); arch(l+s,t+s,r-s,b-s,(0,0,0,0)); hole=body
    c=n/2; R=max(1.5,n*.125); cy=t+w*.46
    d.ellipse([(c-R)*S,(cy-R)*S,(c+R)*S-1,(cy+R)*S-1],fill=hole)
    h=n*.25; a,e=R*.52,R*.80
    d.polygon([((c-a)*S,cy*S),((c+a)*S,cy*S),((c+e)*S,(cy+h)*S),((c-e)*S,(cy+h)*S)],fill=hole)
    return im.resize((n,n),Image.LANCZOS)
B=(29,91,196,255); L=(138,182,255,255); W=(255,255,255,255); N=(11,33,73,255)
sizes=[16,20,24,32,40,48,64,128,256]
def save(name,*a,**k):
    v=[icon(n,*a,**k) for n in sizes]; v[-1].save(name,sizes=[(n,n) for n in sizes],append_images=v[:-1])
save('keygate.ico',B,W); save('locked-light.ico',B,W,locked=True); save('locked-dark.ico',L,N,locked=True); save('unlocked-dark.ico',L,N)
sh=Image.new('RGB',(620,330),'#f3f3f3'); ImageDraw.Draw(sh).rectangle([0,165,620,330],fill='#1c1f22')
for y,rows in((8,[(B,W,False),(B,W,True)]),(173,[(L,N,False),(L,N,True)])):
    for j,(b,h,lk) in enumerate(rows):
        x=10
        for n in [16,20,24,32,48,64]:
            m=icon(n,b,h,lk); m=m.resize((n*(2 if n<40 else 1),)*2,Image.NEAREST); sh.paste(m,(x,y+j*78),m); x+=m.width+16
sh.save('sheet.png')
